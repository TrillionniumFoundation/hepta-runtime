# Master parent and owned root continuation

The original `ssh_master_owner.hepta` remains the only master policy. This
adapter retains its entire input, workspace and output together with the
original root worker and code leases. Initial parent invocation accepts no
worker ticket and performs no filesystem effect.

For parent operation 1 the adapter queues the exact selected root request.
Every accepted worker ticket is received once before another is submitted.
A pending root executes one original effect per worker STEP. Its complete
HSMRR001 result is copied into the original HSMOA001 parent acknowledgement,
with the original generation/sequence, actual monotonic clock and sticky
cancellation/stop bits. The original absolute deadline is never renewed.

Filesystem calls remain on the original native root worker. The caller only
performs nonblocking eventfd read and monotonic clock observation. Root
retirement refuses in-flight work and unreceived tickets; terminal parent
cleanup is checked before worker close and clear-TID join. Retained roots or
original children cannot be discarded because the caller dropped a future.

A persistent claim occupies the exact 1f7e58 worker's reserved trailer at
offset 200. Another parent state cannot acquire that same worker. Parent,
worker, root and native code must stay leased together until final retirement.
The ordinary worker constructor and root programs are byte-for-byte unchanged.

The internal acknowledgement entry handles only the parent's other selected
operations. It never accepts operation 1 from an external producer. Those
other physical drivers still need their full async adapters and public hub
registration; this component alone does not establish complete master async,
endpoint admission, passenger capture, or production takeover.

Qualification preserves the complete original root and worker qualification
programs and their limits. It compiles the actual current master/wire/control
images and runs all 44 original parent receipt controls unchanged. Its new
eight-parent domain executes real native root creation/removal on the original
workers, full parent/root HIA observations, cancellation/stop, original
deadline, foreign-state and premature-retirement controls. The single
no-child spawn failure is explicitly synthetic; this new domain creates no
SSH master. Every native input, workspace and output is read back separately.
