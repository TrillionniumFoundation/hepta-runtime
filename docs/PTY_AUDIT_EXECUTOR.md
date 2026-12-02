# Persistent terminal audit execution

The persistent `pty_start`, `pty_write`, and `pty_close` routes previously ran
their intent and completion audit appends directly on the asynchronous executor.
Each append can wait for the process-wide job audit mutex and synchronous file
and directory barriers. These waits occurred outside the existing 25-second
remote RPC budget. A contended writer could therefore occupy an executor thread
and delay unrelated controller work.

Both appends now hand an owned, fully prepared event to the blocking pool. The
event retains its original action, host, session identity, destination, timestamp,
and serialized bytes. The intent must finish its actual durable append before
the remote continuation starts. Cancelling the caller while its intent is pending
does not dispatch that continuation; the already handed-off append remains owned
until its writer finishes. Completion failures retain the original acknowledgement,
set `audit_recorded` to false, and keep `automatic_retry` false.

The existing process-observation append uses the same owned blocking primitive.
Its error contract and durable file/directory barriers remain unchanged. No
remote RPC budget, audit synchronization, or authority check is removed.

## Regression scope

`jobs_pty_audit_tests.rs` exercises an actual persistent terminal close handler
while another append holds the real audit mutex at its file synchronization
barrier. The test confirms that the terminal writer runs on another thread, the
controller-local effective configuration handler and timer can run, cancellation
does not reach the remote continuation, and the frozen intent is eventually
written under the original identity. The target is a deliberately unusable
fixture address; the successful test never submits an SSH operation.

Additional controls wait at the actual completion synchronization barrier, cancel
its caller while retaining the owned writer, and inject append, synchronization,
and worker failures. They verify exact acknowledgement preservation and error
redaction. These tests run in separate nextest processes under the original CI
configuration in both feature modes.

This change releases the asynchronous executor while an audit waits. It does not
place a new deadline around the audit writer, cancel an operating-system write,
or qualify end-to-end MCP acknowledgement latency. The separate request-audit and
retained-result queues still need bounded waiting and explicit uncertainty after
dispatch. The production installed image is not changed by this source patch.
