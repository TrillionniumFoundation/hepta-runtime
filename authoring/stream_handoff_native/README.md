# Native stream descriptor transaction

This component receives the consenting sender's already-owned Linux pipe and
finalized-history descriptors in a native HIA process. It owns the handoff and
control sockets, validates the complete transfer, publishes an immutable receipt,
and supports explicit recovery of the same handoff identity. It is a private
`handoff_receiver_only` component. Output drain, write/close requests, terminal
archive publication, public prepare launch and default activation are not wired
by this package. The existing broker is still required for those routes.

`author.py` derives HIA assembly from the policy sources and records every source
input. Build-time Python does not run inside the resulting ELF. `kernel.S` is the
closed Linux syscall/borrowed-buffer carrier; the HIA policies decide admission,
ownership, retries, publication and response contents. The retained canonical
JSON image, the original one-shot SHA image and the original streaming SHA image
perform their respective byte operations natively.

## Private invocation

Pass exactly eight stdin bytes, `HIHHOQ01`, followed by EOF. There are no arguments.
The launcher supplies an already-admitted session directory as fd 3 and its
private endpoint directory as fd 4. The receiver checks both directory identities,
ownership and mode, the bound request, and the endpoint's `/proc/self/fd/4` path.
It reads `request.json` from fd 3 and creates `handoff.sock` and `control.sock`
under fd 4 itself. `SO_PEERCRED` therefore identifies the actual native receiver.
Socket paths are never overwritten.

`handoff_native_ready.json` identifies the native receiver and explicitly records
the receiver-only scope. It is deliberately separate from the complete broker's
public readiness contract. Startup exits with a 32-byte `HIHHOR01` diagnostic on
typed refusal: little-endian magic, status 2, reason, zero. Exit 64 is a mechanical
invocation failure. The native process otherwise runs until its owning controller
terminates it. Process exit invalidates descriptor custody; a surviving disk
receipt never establishes live ownership in a replacement process.

## Admission and descriptor custody

The request binds the `stream-` plus 64 lowercase-hex session, one through 64
unique application identities, and the socket root. The receiver checks the
sender's real `SO_PEERCRED`, UID, boot identity, start ticks, non-zombie state and
all four process UIDs. It checks every application identity again before receipt
acceptance and before an accepted response. Application stdio must still refer
to the exact transferred pipe inode and the opposite access direction.

The original required roles are `stdin_writer` and `stdout_reader`; stderr and
the two finalized history descriptors remain optional. Two through five FDs are
accepted. The ancillary buffer deliberately has the original
`CMSG_SPACE(5*sizeof(int))` size. On this ABI its padding can carry six actual
FDs. The HIA decoder remembers every delivered FD before rejecting a sixth FD,
`MSG_CTRUNC`, `MSG_TRUNC`, an empty payload, or an invalid manifest, so cleanup
does not leak the extra descriptor. Unexpected ancillary types are rejected.

Pending descriptors and owned descriptors occupy separate tables. Adoption
moves each FD exactly once out of the pending table. Before receipt publication,
a failure closes pending and adopted FDs and restores the pipe open-file flags
that this transaction changed. After a receipt publication attempt might have
become visible, a failure retains the owned pipe set. Pending duplicates supplied
by a later recovery are checked to be disjoint from live owned FD numbers before
they may be closed.

Immediately before an accepted ACK or live accepted status, the receiver checks
the actual owned pipe FD identities, access, `O_NONBLOCK` and `FD_CLOEXEC`, live
application identities, request and socket binding, and the immutable receipt.
It opens and reads the entire receipt back against the exact bytes that it
published, bracketing the read with file and pathname metadata observations. A
receipt that is merely present, replaced, changed in place or associated with a
dead receiver cannot produce an accepted answer.

## Publication and explicit same-ID recovery

Temporary files are opened with exclusive creation and `O_NOFOLLOW`, written in
bounded partial-write loops, fsynced and inspected before a fixed rename. Receipt
and history publication use `RENAME_NOREPLACE`; only the state record is replaced.
The parent directory is fsynced. The post-rename stat is recorded separately:
rename legitimately changes ctime, so a pre-rename ctime is not reused as if it
were a post-rename observation. Receipt bytes are independently verified before
an accepted response.

The transaction states are:

| State | Meaning | Error handling |
| --- | --- | --- |
| No committed receipt | Descriptor admission or pre-publication preparation | Close this transaction's pending and adopted FDs; preserve existing archives |
| Publication outcome unresolved | A receipt rename was attempted but its effect is not yet established | Retain owned pipes and the receiver's own pending receipt; no accepted response |
| Receipt published, state incomplete | Receipt exists but state persistence or later proof failed | Retain owned pipes; report an uncertain outcome |
| Receipt and state complete, custody proven | All required proof has just succeeded | Return accepted with the exact receipt SHA-256 |

An explicit same-ID transfer may recover the last three states. The sender may
be a new same-UID process; it proves its own current identity and presents the
same session, application identities, manifest, actual pipe inode/access and
finalized-history metadata. The receiver's existing owned pipe set must still be
live. The receipt retains the historical original sender; recovery neither
rewrites that sender nor replaces the receipt. Newly received duplicate handles
are closed, state persistence is completed as needed, all proof is repeated, and
the ACK includes `recovered:true`.

No code here automatically retransmits a handoff. After any attempted send, the
existing sender helper continues to classify an unconfirmed ACK as ambiguous.
Its original lost-ACK reconciliation still requires the exact historical sender
manifest, exact receipt and live owner result. A live status response remains
uncertain while state persistence is incomplete. A new receiver with only an
old receipt refuses startup because it has no owned pipe table to prove.

## Finalized history

History must be a same-UID, read-only regular file with the exact stated inode,
device, length and SHA-256. The original native streaming SHA ABI processes 64 KiB
chunks, so this path does not silently impose the one-shot helper's 8 MiB input
cap on a history file. The streaming helper's original total-byte domain is
retained. Source metadata brackets hashing and copying. A matching existing
archive may be reused; a different archive is preserved and causes rejection.
Fresh copies use exclusive temporaries, fsync and non-overwriting publication.
Each history FD is closed as soon as its successful seed/verification completes;
only its immutable manifest metadata remains in the owned table.

## Build and evidence

The author enforces the existing module ceilings of 128 functions, 1,536 blocks,
8,192 operations, 256 blocks per function and 16 block parameters. The qualified
receiver has 78 functions, 1,424 blocks and 6,829 operations. Its generated HIA
source SHA-256 is
`0d4d97c727cef42843d6ef59c72e8ed7ae18ac13aab0dd5f4936cdaf1ff131a7`.

The recorded native build uses Hepta
`6056b159a3a9201017976f9f2d6b37910c72ac51` and its existing cold-admission adapter.
The package binds these original helper sources and images:

| Helper | SHA-256 |
| --- | --- |
| Original one-shot SHA source | `93e97ac37f91fea4e0fa927f1af3b197bff31fb5f8edd2bfd4e70566fdc23c80` |
| Original streaming SHA source | `80df3148e5dc8df8ab4c43e5d1edd1b4057dcdcffe5a06c3635bfee17a779054` |
| Retained canonical JSON image | `6d86d4d2184b415ae7284dcebab9261ded1886a1e7fe71b9f11aeb426184edbd` |
| Qualified streaming SHA image | `d18077e7a13f00859e61101cf487ae579def62df2f5288066dfbb305ae386bfc` |
| Qualified receiver image | `f33c3032cf42bb8b298ddb9c9a99341d16ebeb3cddf7b59496e49978c20956c3` |
| Qualified Linux ELF | `d934aec2d884c5f79bc55994f1878a6b629db9cbee976b97400b25716aac7d7a` |

Build and qualification are separate. The initial ELF compiled successfully but
failed its first three-case run: normal receipt proof mishandled rename ctime,
and the observer's history launcher retained `CLOEXEC` on borrowed fd 3/4 when
dup returned those exact numbers. Both the original failure and the corrected
results remain in the evidence. The second ELF then passed all 23 live-process
controls in `tests/hia_native/stream_handoff_native/qualify.py`:

- Valid owned pipes, finalized history, history larger than 8 MiB, and exact
  existing history reuse.
- Real pre-receipt archive conflict; real post-receipt state-temp conflict with
  retained pipes and same-ID recovery; actual lost ACK; new sender process
  recovery; dead owner with a surviving receipt; changed receipt bytes.
- Missing quiescence, stale sender, stale inode, wrong access, actual wrong app
  stdio, and a regular file substituted for a pipe.
- Six delivered rights, ancillary truncation from seven rights, empty packet
  with rights, and a payload exceeding 128 KiB.
- A public-mode socket directory, an existing socket path, and an existing
  receipt that must remain untouched.

Three further controls call the exact native owner image with explicitly
injected peer observations. They cover same UID, different UID and short peer
credentials before `recvmsg`. They are native policy unit controls, not live
cross-UID transfers. The original 11 descriptor helper tests also run unchanged,
including their original mocked cross-UID test. Their helper scope is recorded
separately; they are not counted as 11 additional live native receiver cases.

Each live fixture records its created process PID and start ticks, actual FD
metadata, receipt/status observations and cleanup. Test cleanup only terminates
the fixture's proven child processes and checks that their original identities
are gone. It grants no production recovery or process-termination authority.
