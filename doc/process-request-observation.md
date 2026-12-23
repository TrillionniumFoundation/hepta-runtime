# Exact original-request observation

## Public surface and result

The process_observe_request MCP tool and native::observe_indexed_request SDK
function observe a retained original process after its start acknowledgement
and job ID were lost. Both accept the existing ProcessStartParams schema. The
configured host, exact key, executable, argv, cwd, environment, stdin, timeout and
resource values must reproduce the original canonical request. The existing full
request_digest is reused; the key is separately bound. An incomplete key-only
request is invalid input. Guessed defaults do not search for a similar request.

| lookup_state | Meaning |
| --- | --- |
| ORIGINAL_OWNER_OBSERVED | One retained original owner matches the exact request, current configured host and controller root. The original status path was called for that owner and local source custody was revalidated before returning selected status fields. |
| UNKNOWN | Retention, binding, ownership, status or the deadline was unavailable. A retained ambiguity or retired_unobserved status also produces UNKNOWN. |

Every result sets observation_only=true, uniqueness_proven=false,
replay_authorized=false, launch_submitted_by_observer=false and
automatic_retry=false. UNKNOWN does not prove that the old operation did not
execute. It authorizes no new key, replacement job, replay or retirement.

An observed owner is not automatically terminal. Exit code, terminal confirmation
and output durability retain their meanings from the original status fields;
missing facts are not inferred. The result contains only owner ID, configured
host, request/key digests, original creation time and launch state, plus selected
status fields. It never echoes argv, environment, stdin, SSH target, arbitrary
remote payloads or the full JobRecord.

The fixed 15-second deadline covers same-key waiting, bounded local reads and the
original status observation. No public parameter can increase it. Output is
capped at 16 KiB, below MAX_RESULT_BYTES. A blocking reader retains its original
key guard until it finishes if its caller cancels or the deadline expires. The
observer cannot steal the lane or dispatch a launch.

This is a positive observation facility, not a global uniqueness check. Existing
process_start admission, idempotency lookup, predecessor fences, reconciliation
and retirement remain unchanged. The old native observe_request remains intact;
the new route never falls back to it or its full registry scan.

## Publication order

The existing publish_pending_record and publish_pending_selected_record closures
remain inside run_start_io with their original start/owner/selected guards.
Original audit and durable pending JobRecord publication happen first. Only then
does save_pending_with_request_index attempt auxiliary retention. It allocates
no owner ID. Ordinary status and launch-outcome publication do not update the
index. There is no global namespace anchor or automatic migration.

A private request-owners-v1 directory lives under the already owned controller
state root. Its filename is a domain-separated digest of configured host and key;
raw keys never become path components. The sidecar binds the full request digest,
original owner, creation time, physical root/jobs directory identities and a
digest of immutable JobRecord fields. The existing outcome publisher may change
launch_state and launch_error without changing that owner.

A new sidecar is create-only, private, descriptor-checked, fsynced and read back.
A partial or corrupt sidecar stays unavailable; it is not repaired. Identical
retention preserves the original sidecar bytes. An observed conflicting owner or
immutable binding is retained as AMBIGUOUS through a private fsynced temporary
record and atomic replacement. This state cannot be selected or rebound.

Retention failure logs the original job ID and failure. It cannot remove the
already durable JobRecord, abort an otherwise valid old start decision, release
the key, or authorize another launch. Existing controlled-registry admission
does not permit retirement to allocate a second owner for the same host/key.
Retirement deliberately preserves JobRecord, so the original status must be
checked for retired_unobserved instead of assuming local launch_state changed.
Original idempotency and predecessor-owner fences still prevent actual repeats.

## Filesystem, restart and information boundaries

Readers walk the absolute root component by component with O_NOFOLLOW, and open
exact relative directories/files with O_NOFOLLOW, O_NONBLOCK and O_CLOEXEC.
Directories must be private and account-owned. Files must be regular, mode 0600,
account-owned and have one link. The sidecar bound is 8 KiB. The selected complete
JobRecord retains its existing 4 MiB bound, not the separate 1 MiB cache limit.

Names are bound to held descriptors. Device, inode, mode, ownership, link count,
length, timestamps and complete original bytes are checked, then revalidated
after the status observation with current configured controller ownership.
Links, replacement, unsafe permissions, growth and changed bytes fail closed.
The reader never enumerates other jobs, creates directories, writes or repairs
retention, obtains effect admission, reconciles a launch, signals or retires an
owner. Common MCP request-audit behavior remains unchanged.

A cold controller needs the original physical root/jobs identities, complete
request, private permissions and current host binding. No process-local index
generation is required. A copied or independently reset state does not inherit
the old root identity, and unrelated roots have no global uniqueness guarantee.

An unrecorded external mutation plus failed conflict publication cannot be
reconstructed from missing bytes after cold restart. This facility does not
claim to solve that information-loss case, arbitrary same-account tampering or
storage failure by asserting uniqueness. A successfully retained AMBIGUOUS
marker is always refused; the old start/fence logic remains actual admission
authority.

Owners without a sidecar remain UNKNOWN through this route. Installing this
source cannot retroactively recover an old acknowledgement. In particular, the
earlier Mac UNKNOWN is not resolved or qualified by this candidate.

## Contract and verification

The separate descriptor is
deploy/contracts/hepta-process-request-observation-v1.json. It describes only this
route. Historical full-operator v1–v12 contracts, existing gateway allowlists,
installed services and qualifications are unchanged. A Rust sibling test joins
the descriptor to generated router metadata and the actual ProcessStart schema.

New sibling controls cover complete request binding, missing/corrupt retention,
synthetic same-digest owner conflicts, retirement without record rewriting,
descriptor replacement, links, FIFO inputs, permissions, root and size changes,
payload privacy, protocol metadata and the deadline. An isolated test child uses
a local SSH recorder and disabled execution policy to check status-only behavior,
key-lane timeout and preservation of the durable owner after retention failure.

These are source candidates for original CI. Static review does not establish
Rust compilation, real device execution, deployment, recovery of old UNKNOWN
owners, or any new HIA platform qualification.
