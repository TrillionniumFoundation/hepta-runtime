# Private native stream input owner

This component adds HIA input write/close policy to an already admitted receiver.
It is not public activation or complete broker replacement.

The shared receiver provides a canonical control packet from a same-UID peer
and current owned-descriptor proof. The independent input image owns request ID
validation, the original 64 KiB payload limit, deployment-bound original strict
base64 decoding, SHA-256 identity, full streaming journal lookup, intent and
final receipt ordering, the five-second pipe-write interval, and input close.

A durable intent is written and fsynced, and its parent directory is fsynced,
before any pipe write. A matching historical request is returned with reused
true; an intent remains an intent and never causes a repeated pipe write.
A final-journal persistence failure poisons further input in the live owner:
the client must retain its identity, and no implicit retry resends bytes.

Close marks the retained input FD as BAD before the close syscall. The closed
fact survives state publication failure. A subsequent close requests only state
publication; it never closes a reused numeric descriptor.

## Integration ABI

The entry has the common borrowed-buffer ABI and shares the receiver's 4 MiB
workspace. Its private words are at 3200..3455 and buffers at 2270000..2497287.
I_PHASE is independent of the receiver phase. Set it to zero for a new request.
Return 16 requests one mechanical effect and reentry. Return 0 has prepared
STATE_BODY and ACK_SIZE for the receiver's normal reply path. Return 4 requests
the coordinating HIA owner to persist complete state with stdin_closed true;
it must clear I_CLOSE_PENDING only after durable publication and then reenter.
A failed publication leaves I_CLOSED and I_CLOSE_PENDING intact.

Effects 34..38 are a fixed SIGPIPE disposition, a fixed-name private journal
open, the retained JSON image on a bounded journal line, the original native
binary codec, and a fixed-name journal lstat. They introduce no application
signalling, request-controlled path, evaluator, or external interpreter.

The package must pin base64 mode 8 for the observed Desktop contract or mode 9
for the observed ROG contract. A request cannot choose a different grammar.
Native qualification must start with SIGPIPE set to SIG_DFL to prove that the
native carrier handles a real closed reader itself.

The caller must preserve output fields when publishing close state. The
receiver's ownership proof must recognize a deliberately closed input row and
must never treat a recycled numeric descriptor as retained custody.
