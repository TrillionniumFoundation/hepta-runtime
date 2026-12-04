# Recover a job's durable audit intent

The controller can die after syncing `process_start_intent` but before the
original pending-job receipt is published. The replacement HIA bridge keeps
the original job ID; another process can finish that same intent and then
enter the existing receipt and launch phases. It does not report a remote
launch based on audit state.

This is a **paired opt-in source projection** for the exact Hepta delivery and
the existing public slot-82 continuation projection. It does not activate
either side, replace frozen qualification inputs, or change provider or
controller ownership configuration.

## Writing and replay

- Both paths take the original audit stream inode lock. The controller and
  request-audit leases are separate. The inner bridge binds a 128-byte private
  reservation to the stream device/inode, host/key, request binding, original
  job creation time/PID, and audit position/time. The reservation's original
  record format is unchanged. Sync the temporary reservation, rename it
  without replacement, then sync the containing directory before using it.
- A single fixed, synced active hard link witnesses ownership before the
  first audit byte. While it is present, a different key and the outer
  writer refuse without appending or dispatching SSH. Only the owning
  reservation may complete an exact prefix. An unknown or mismatched prefix
  is preserved byte for byte for explicit recovery. No tail is truncated.
- If a crash happened before the active link was created, other complete
  lines may precede the first intent. Replay checks complete lines for the
  exact original row, and never coalesces observations or unrelated events.
  It syncs even an existing complete intent, removes the active link only
  after successful data sync, and performs the original directory sync and
  named-inode checks. No pending receipt or launch occurs before these
  barriers or after the original request deadline.
- A different key blocked by a crashed owner can proceed after the owning
  request is replayed. If the owning request is unavailable or the tail
  differs, recovery remains fail-closed. The persistent reservation is evidence;
  this projection does not garbage-collect it or quarantine unrelated records.
  Do not activate one writer while other writers still ignore the active link.

## Reproduce

```sh
python3 -I -S -B authoring/jobs_audit_intent/author_inner.py \
  --hepta /path/to/exact/D6056 --output /path/to/new/inner-projection
python3 -I -S -B authoring/jobs_audit_intent/author_outer.py \
  --runtime /path/to/this/runtime --hepta /path/to/slot82/authoring/compiler \
  --output /path/to/new/outer-projection
```

The Python authoring tools are not used by either running product. They verify
fixed inputs and regenerated HIA sources. Native qualification must also pin
physical images, preserve the original role ABI, and run both writers on the
same ordinary filesystem. This change does not establish provider behavior,
remote submission recovery, power-loss qualification, or whole-service
installation.

The outer projection includes the reviewed 3888–3912 request-node allocation.
After composing **all** public adapters, validate and freeze their final
assembly with `authoring/public_audit_await/node_layout.py` before invoking
the assembler. A projection alone is not a checked final layout.
