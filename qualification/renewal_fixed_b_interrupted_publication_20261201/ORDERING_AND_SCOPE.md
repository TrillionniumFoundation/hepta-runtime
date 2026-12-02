# Publication-order proof and controller obligations

Let R be the original inverse reservation, C the immutable candidate, J the native
and byte journal chain, and M the research marker. No mathematics or learned tensor
formula is changed by the hook.

## Native happens-before relation

In the unchanged production call path, registered execute_admitted_profile
writes CLAIM before native work, EXECUTION after native work, CERTIFICATE after
full native success, and TRIAL before reserve_inverse. commit_prepared then seals
the byte intent, calls reserve_inverse, and calls publish(candidate).

reserve_inverse returns only after complete original bytes, manifest, file fsync,
stage fsync, root fsync, readback and reservation-record completion. publish
returns to the inserted hook only after the candidate stage file and directory
fsync, exclusive rename and root fsync. The candidate reconcile call and outcome
write remain textually after the hook. The same cohort store lock and retained owner guards are held throughout. The
private execution additionally requires the existing effect-owner fence to be
configured and required: an unconfigured permit is not a lock. This study does not
change or transfer an existing production owner epoch.

The hook independently verifies:
- Exact ARM whole SHA, execution/nonce/state, fixed source/method and compiled
  source commitments.
- Claim semantic SHA equals the expected original attempt; actual credential-bound
  authority equals the byte intent's authority; original protocol/model/graph
  hashes match the frozen fit11/GEN0 source.
- Actual trial mapping equals the opaque candidate binding; execution and
  certificate full-byte hashes equal those retained in the binding.
- Byte intent and seal exactly equal the native intent; candidate publication
  intent is exact; reservation revalidates under the existing original_backup.
- Original and candidate whole bytes pass the existing exact inverse/radius
  relation. Inverse artifact, candidate outcome, inverse intent/outcome and
  complete/recovery/unknown outcomes are absent.

The controller's proof of a hit requires its already-authenticated executable and
owned live process, not the marker alone. M is never an authorization token.

## Failure partition

1. Feature absent: the new module/call are compiled out.
2. Feature present, launch SHA absent: observer returns before any runtime/filesystem
   access. Default publication and compensation proceed.
3. Arming/validation/serialization fails before M is attempted: error propagates
   through the existing candidate-publication error path; original finish attempts
   compensation. No selected fault is claimed.
4. M write succeeds: observer enters a permanently pending future.
5. M write returns an error (including after rename or a full visible write):
   observer still enters the same permanently pending future. It cannot resume
   candidate reconcile or inverse publication.
6. M write itself remains pending: the marker is insufficient for a positive hit
   unless the complete original chain is independently checked while the owned
   process remains live. The controller may only claim the native phase already
   completed before the write attempt; it cannot claim marker fsync.
7. Runtime/process terminates independently: an extant marker cannot turn that
   unknown or independently caused death into the planned SIGKILL.

For cases 4–6 a valid complete M, nonce and native chain establish the native phase.
No fallible operation after the marker attempt can return into the original
publisher. This is why an I/O error must not be returned by the marker writer.

## Controlled interruption

The external controller must possess the original pidfd from process creation,
record its PID/start-time/boot identity and full research ELF hash, verify the
actual loopback HTTP authentication path, and ensure only its new experiment can
write the private directories. It reads bounded raw files; it must not accept a
JSON boolean saying another process is dead.

Before the experimental signal:
- Both original source/method and the new lifecycle execution identity are fixed.
- All four native records, all four byte records and both complete gzips match
  marker commitments. Their real paths are derived from the owned state root and
  validated native IDs, never from arbitrary receipt path strings.
- Existing inverse and terminal outcomes are absent.
- Native claim, source session and original HTTP owner binding agree.
- The pidfd is live; the marker PID is its process; exact marker bytes have been
  independently retained; kill-intent record is durably written.

Only then may pidfd_send_signal(SIGKILL) target that same owned writer. Successful
signal delivery plus wait4 must report the expected signal. A process already
dead, missed marker, deadline kill, transport timeout or unknown cleanup is a
failure/UNKNOWN branch, never a qualifying hit.

After death, independently inventory the immutable retained chain. No new graph,
head, DP, solver or candidate may be generated. All recovery calls use the original
attempt ID and same new research ELF, with the barrier launch variable absent.
The retained original inverse stage must be enough; no new inverse capacity or
original source file is allowed to substitute for it.

## Recovery and remaining assumptions

The existing registered recover loads the charged claim under current credential/
policy/state binding, follows the durable TRIAL mapping, then restores before
reading optional evidence. It may reconcile the published candidate and publish
the reserved inverse. The resulting artifact must equal the original gzip byte
for byte, protect all nonhead/B49 words and preserve the original input archive.

Different credential refusal must match the native owner/authority-specific error
for this registered path. Generic isError, absent input, wrong schema and unknown
journal are not credential-denial evidence.

The same credential's second recovery must use the same journal and artifact,
return the saved result consistently and consume no new scientific work. A test
fixture authority or local boolean cannot prove actual HTTP credential binding.

This design deliberately does not cover loss before TRIAL mapping, during partial
inverse reservation, before candidate fsync, power failure, arbitrary tampering,
unsupported filesystems, or transferring another operator's journal. Those are
separate stages and require their own narrowly specified evidence.

## Scoped semantic budget, R2 correction

The original fit53/world48 combined-v2 transaction is already spent. R1's proposed fresh-state recompilation of that source is withdrawn, not executed. The hook now selects the original allowlisted fit11/world62 source only. The complete authorized-call inventory excludes that v2 method from the still-UNKNOWN Runtime242 exp operator, seen437 Python diagnostic and qiqian environment code. Their status remains UNKNOWN; they do not turn into successful or absent calls.

A fresh state, credential or research executable is not proof of an unused budget. The trusted parent controller's bounded authorized-call inventory and the real native prepare semantic must both pass. A create-only controller claim keyed by that semantic ID is retained before the sole roundtrip. Any selected-source ambiguous claim closes admission. No method rename or old journal deletion is used. The new source affects the first authorized fit11/v2 attempt, not a repeat of fit53. If the sole solver abstains, the barrier is not hit and no alternative is tried.
