# Native fixed Reset edit, proof, inverse and explicit recovery

`weight_reset_scalar_roundtrip` performs an isolated scalar parameter edit,
authenticates the actual published bytes with the native Reset checker, and
publishes the exact inverse within the same retained Rust operation. It reuses
the existing artifact publisher, guard journal and effect-owner fence. It does
not overwrite the source, change an active model pointer, adopt a candidate or
deploy a service.

The mathematical contract is unchanged from
[the read-only Reset certificate](RESET_SCALAR_OWNER_CERTIFICATE.md): one
declared unitless diffusion/reset law, one original 76-byte container, and one
`reset_r:F32[1]` edit. The fixture's compact-domain gap and assumed utility
are not evidence of real trading returns or a whole-network optimum.

## Finite interface

The strict top-level request has three fields:

| Field | Contract |
| --- | --- |
| `patch` | Existing `PatchTensorParams`, naming the fixed original baseline, `reset_r`, and exactly one index-zero edit from `0000003f` to a finite F32 word in `[1/4,3]` |
| `proof` | Fixed profile, expected native read-only checker identity, plan/certificate strings and SHA256 values, and exactly the two pinned source contents |
| `expected_implementation_sha256` | This roundtrip adapter's named-source identity |

The replacement word in `patch` expresses the requested action. The arithmetic
checker consumes the bytes reopened by the artifact owner. It does not accept
an agent's replacement word as an observation. The original full-container
commitment remains
`19f70a6ed8602783aa620b32aa52a8b284e39cb6580d35c455869c0d9afaa74b`.

The roundtrip certificate is capped at 256 KiB to fit the existing journal's
1 MiB canonical-intent limit. Plan/source and arithmetic limits remain those
of the read-only checker. The result is capped at 256 KiB. MCP transport
allocation is not bounded by these post-deserialization checks.

## Ownership and durable sequence

Before publication, the artifact owner derives the candidate's complete
expected manifest and artifact ID using its existing identity function. This
closes the gap where a process can publish a candidate and die before recording
the publication reply. An expectation alone is never reported as an observed
publication.

The operation persists these existing journal record types in this order:

1. Exclusive `intent.json`, binding the typed request, roots, state directory,
   expected candidate identity and named implementation sources.
2. Actual immutable candidate publication through the existing artifact owner.
3. `candidate.json`, after full manifest and 76-byte owner authentication.
4. Exact proof over the owner-opened candidate and original baseline.
5. Exact inverse publication through the same artifact owner, followed by
   complete original-byte/SHA and descriptor/path revalidation.
6. `completion.json`, only when the necessary owner and record checks succeed.

`first_failure.json` is immutable once written. Reconciliation preserves the
first failure instead of replacing it with the latest outcome. Quotas,
exclusive rename, descriptor-relative journal operations and private file
permissions are inherited from the existing owners without relaxation.

Every ordinary proof error after an authenticated publication proceeds to the
inverse attempt. Failure of inverse publication or final authentication returns
`accepted=false` and no verified-restoration claim. A quota or filesystem error
cannot be turned into a positive receipt merely because arithmetic passed.

One non-queued Reset worker is shared with the read-only tool. Its permit and
the real effect-owner admission fence stay inside the retained task until
publication, proof, inverse and completion terminate. Blocking arithmetic also
owns a permit clone. Cancelling the caller drops its response handle; it does
not release the still-running task's ownership.

The original 30-second cooperative proof deadline is not renewed. A separate
360-second cooperative owner/readback budget permits compensation after proof
expiry. Publication and inverse futures are not wrapped in a timeout that
could detach a late rename and prematurely release its fence. These are not
hard process-wall or storage-I/O termination guarantees.

## Same-request recovery

Recovery is an explicit replay of the identical request in a fresh process.
There is no new background recovery daemon or owner-election mechanism.

An existing incomplete intent is always treated as an interrupted, rejected
attempt. The operation authenticates the expected candidate, performs the
inverse, and may complete a durable recovery record, but cannot turn that
interruption into candidate acceptance. If interruption occurred immediately
after intent and no candidate exists, reconciliation may publish that candidate
for the first time and then publish its inverse. The receipt must not claim
that publication preceded the crash.

A completed request requires both its actual candidate and actual inverse to
remain present. It reauthenticates both, reruns the full proof, and compares the
entire semantic result with the completed record. It neither skips computation
by trusting a receipt nor recreates deleted completed outputs. Descriptor and
path checks also cover replacement between the initial read and final check.

## Qualified observations and limits

The source-bound package at
`qualification/reset-native-roundtrip-20261204` contains 73 passing isolated
Runtime tests, actual SIGKILL/restart observations at five persisted boundaries,
real cancellation/fence checks, both feature-mode clippy checks and an actual
full-CLI stdio qualification. The stdio run performed 19 RPCs across nine
scenarios without a separate client patch or restore RPC.

One stdio case exhausted the existing artifact-count quota after candidate
publication. Inverse failure stayed unverified and preserved the original
failure record. After removing only test-owned empty quota directories, the
identical request restored all original bytes while remaining rejected. This
qualifies refusal and later explicit recovery; it does not promise successful
compensation while storage remains unavailable.

SIGKILL hooks exist only in the separately identified test binary. The actual
full CLI has no production pause hooks. The two binary identities and scopes
are recorded separately. Source identity uses the domain
`hepta-reset-roundtrip-owner-named-source-v1\0` and the same path/NUL/u64-length/
raw-byte framing as the read-only adapter, extended to the transaction,
records, artifact expectation, journal and effect fence. It is not a complete
executable identity.

All outcomes retain production eligibility, incumbent adoption, market-law
authentication and active-model modification as false. An immutable inverse
artifact is not a serving-model rollback. Cross-version journal migration,
same-UID privileged tampering, power-loss durability, automatic incumbent
adoption and general market-law/large-checkpoint editing remain outside this
fixed Linux qualification.
