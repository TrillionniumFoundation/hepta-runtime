# Native output component v3

This newly reconstructed source is output-only and has no inherited qualification
from the unavailable local v1/v2 source. Its HIA policy owns drain ordering, inode
and access checks, partial writes, original five-second deadline, EOF, application
identity checks, archive fsync, and complete final publication.

The caller supplies the existing receiver's four-MiB workspace only after
COMMITTED=1, OWNED_VALID=1 and STATE_PERSISTED=1. Receiver PHASE remains untouched.
Output state occupies 3520..3999; buffers occupy 2800000..4000000. O_PHASE is
independent and uses 450..549. I_CLOSED at3216 is the input component's close fact.
Existing owned descriptors remain at OWN_BASE with the original 256-byte rows.

Return16 requests the specified closed mechanical effect; store the kernel
result in shared RESULT and call the same image again before another module.
Return0 yields after at most one64-KiB chunk per output stream, or when waiting
for adoption/application termination. Return2 reports capture uncertainty and
retains evidence/custody; it never authorizes success. Return3 proves all archive
fsyncs, final-temp fsync, non-overwriting final rename, directory fsync and exact
final readback succeeded in this process. No output_durable public field is added.

Effects31 read an owned pipe,32 open stdout/stderr fixed archive names with
APPEND, and33 select a single fixed final-file syscall. Existing effects5/6/7/9/
14/19/20/21/27/28 retain their original carrier behavior. Integrators must route
31..33 to kernel.fragment.S and add fixed names final.json and .output-final.new.

EOF sets the owned row FD to BAD before close; role/inode metadata remains.
The combined receiver proof/status renderer must consult output EOF and input
I_CLOSED instead of treating a reused numeric fd as live custody. No public
receiver activation is implemented here.

The fixture carrier accepts an explicitly injected receiver workspace and real
borrowed FDs solely for output policy controls. Such controls are not whole
receiver/handoff qualification. Fsync faults injected by strace remain labelled
injected; SIGKILL receipts remain killed/uncertain, never complete.

## Explicit status/state snapshot

Set O_REQUEST_MODE=1 at3712 only after the output image returned0,2,or3.
A return16 still belongs to this same output invocation. Return4 means a complete
current state is ready at the pointer stored at3760, with its size at3768.
Snapshot mode reads actual archive pathname metadata and refreshes every bound
application identity, even before the first drain initialization. It saves and
restores the output continuation and shared prior RESULT. It neither drains nor
publishes. The request mode clears itself when the snapshot is ready.

Current state uses separate buffer3400000 so an uncertain final publication's
retained exact bytes at3000000 stay intact. A completely published final reuses
those original final bytes. A capture failure yields output_complete=false and
capture_error; an unreadable application observation is recorded as uncertain.
Snapshot state is suitable for live status and the input close state publication.
