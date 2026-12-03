# Original operator launch fencing

This candidate adds a forward fence for a previously allocated operator job in
the Python SSH route. It keeps the original controller record, job ID, request
digest, request, launch and terminal files unchanged. Native-only job and
system-jobctl routes retain their existing cancellation owner.

A pending or launch-unknown cancellation may acquire the original launch lock
and supervisor lifetime lock without blocking. If no original owner or child
marker is present, it creates an exclusive owner-intent tombstone and a separate
fence witness. Both original main 0d649648 and the current a83c60a8 launcher
reject that marker before a workload; their unchanged supervisor bodies reject
it under the original lifetime lock. Existing owner records, corrupt artifacts,
linked files and source-binding mismatches do not authorize a replacement.

The receipt binds the full original job ID, absolute job directory, unit and
request digest, the observed directory device/inode/UID/mode, and the complete
request bytes when present. An existing original launch nonce is retained. A
missing original nonce remains null. No request or exit record is synthesized.
The marker and its directory cross their durability barriers before the witness
is written. Readback reopens the absolute no-follow path, checks owner inventory
and lock identities, rereads the complete request/marker/witness bytes, and
compares the private state/jobs ancestry.

## What the result proves

The launch_fenced acknowledgement means that the observed directory
incarnation contains a durable forward marker. Its state remains
effect_unknown, with status_authoritative=false,
termination_confirmed=false, past_effect_outcome=unknown and
automatic_retry=false.

A controller that never retained the remote directory inode or original launch
nonce cannot prove that no earlier supervisor holds a renamed or deleted
directory. The controls deliberately execute that case: an original supervisor
pins the old directory, the path moves, the current path receives a fence, and
the original supervisor still executes its payload. The result stays unknown.
This is why the candidate never publishes an authoritative cancelled terminal,
creates a replacement job ID, or authorizes a new-key replay.

A missing directory or not-yet-published request now has a structured unknown
observation. Normal completion, original PID identity checks, cancellation
signals and terminal witness validation remain with their existing owners.
A partial fence can only continue the same complete immutable marker; it cannot
rewrite a prior owner or turn a corrupt marker into a successful receipt.

## Validation boundaries

The retained legacy launcher fixture contains exact extracted Python literals
from main commit 0d6496483b0119bc8a55ee08779ac4e4d4ec0366, jobs.rs blob
439cf322d219e33703275d05768b87959d0d5968. It is test input and is never imported
as a production implementation. The current source uses its actual embedded
launcher and supervisor.

The new controls execute real original supervisors and child payloads, lock
contention, namespace replacement, stale nonce/binding refusals, fsync failure,
witness loss, and the renamed-directory counterexample. They are protocol
controls. They do not establish that any deployed legacy UNKNOWN request never
executed, close an installed MCP campaign, qualify the native Worker, or replace
the original fifteen-minute native preparation and collection gates.
