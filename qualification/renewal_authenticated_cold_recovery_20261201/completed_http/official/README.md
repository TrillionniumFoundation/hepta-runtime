# One official completed-cold control with the existing root executable

**DRAFT; no transport, server, control, original model or new build has run.** The original primary plan remains unexecuted after executor loss. This is a proposed new execution identity, not a retry of a failed scientific attempt.

## Exact old executable, new lifecycle experiment

The only eligible executable is the completed root build from Runtime commit
72782bc224f14bf827adf6d6b06ae28bfe91282b, official run 46560497433, job
142346427596, artifact 15446321582 named combined-v2-root-executable.

Its whole original ZIP is 89,954,477 bytes with SHA-256
038881e3358260d1ab3db016378048d35139dba5ba7a28ca13a4e6aae44de0e9.
The root executable is 29,189,264 bytes with SHA-256
4d51ff7a1361b8dac765ff83e9488e36871aa0a8d3bdff716102b8ded086dfb8.

The pre-existing independent readback is preserved at commit
4b5dc4f06b8d7f5eb41d1c294f45f6ab1a67115f, under
qualification/renewal_registered_v2_root_build_20261201/evidence/build_20261201/INDEPENDENT_READBACK.original.json
(2,570 bytes, c87062aacb717ebc5d74e49a3894074fb306d2b3f897927fa1332e46cd6c79d4).
That full record was recovered and read before this draft; the current API artifact
metadata agrees with its whole ZIP hash. The new transport will still read every
ZIP member fully, verify CRC/size/SHA, and require the exact BUILD_RESULT,
ROOT_BINARY, ELF and full source archive. An existing ELF alone cannot pass.

No cargo, rustup, compiler, source rebuild, alternative binary, original
qualification control, original checkpoint, graph, hidden state, DP, solver or
training call exists in this new wrapper.

## Trigger and source identity

The workflow is .github/workflows/public-f32-cold-actions-20261201.yml and only
matches the new branch research/wsp-public-cold-actions-once-20261201-4cbd.
The current draft is saved on the separate review branch. Both PLAN.json and
CONTROL_PROTOCOL.json hard-refuse while DRAFT. Creating the execution branch
is a separate root-reviewed action after a metadata seal.

The wrapper requires official run number 1 and attempt 1, exact repository and
workflow, current head SHA and the predeclared branch. It re-reads the original
run and job terminal and the unique artifact identity. The trusted controller
must not create a second eligible execution; failed/unknown outcomes never
authorize rerun. The new concrete GitHub run ID and resolved request paths are
recorded before the single external fork.

Six already-reviewed cold-control source files are staged byte-for-byte.
The new control protocol explicitly replaces only the execution environment
and paths. It is not silently generated from the primary draft at runtime.
The original primary PROTOCOL.json stays DRAFT and unchanged.

## Environment and budgets

This is an ubuntu-24.04 x86_64 Actions host with CPython 3.12 under -B. Exact
Python executable SHA, version, kernel fields, affinity and actual output
filesystem are observed. No host/node name is published. Required Linux pidfd,
P_ALL, wait4, subreaper path and an initial ECHILD boundary must be available.

The controller needs at least 512 MiB actual free space. Original transport is
bounded to 180 seconds and exactly four metadata reads, one authenticated
redirect response and one credential-free ZIP body. There are no retries.
The original control's worker/server/group limits are unchanged. Its P_ALL
owner remains the cleanup authority. The controller's self soft CPU limit is
60 seconds; the inherited hard ceiling remains 485 seconds solely to allow the
unchanged owner to lower its nested limits. This is not an aggregate CPU limit.
The official job timeout is twelve minutes, including transport and upload.

All measured costs are retained by stage. The outer waited child includes the
external observer, owner, worker and HTTP servers. These inclusive totals must
not be added together. Final receipt encoding, artifact upload and official
cleanup tail remain UNKNOWN unless separately observed.

## Authentication, privacy and original bytes

There are two entirely separate credential domains.

The short-lived read-only Actions GITHUB_TOKEN is sent only to the exact
api.github.com host. The ZIP redirect is followed once without Authorization,
without proxies and without automatic redirects. Only the declared HTTPS
delivery suffixes are admitted; any other host stops this attempt. Signed URL
text is never saved. The token is removed before the external control launch,
whose entire environment contains only PATH and PYTHONDONTWRITEBYTECODE.

The runtime uses two newly drawn one-time synthetic test tokens A/B, a new
loopback endpoint, a new deny-only synthetic host entry, new policy/state/fence
and the fixed 240-byte public fixture. It does not open a user token, session,
configuration, host, checkpoint or old control directory. All runtime owner,
session and authority hashes appearing in the control's raw HTTP bodies belong
to this newly created test identity. Reusing A after stopping A_initial tests
the intended credential-scoped cold boundary, not ownership of any real user
credential. B must be refused with the exact reviewed session-scope phrase.

The workflow uploads **only bundle/**, not the whole work root:

- Full new public-fixture CONTROL_RESULTS.zip and its unchanged raw HTTP bodies,
  after owner-certified cleanup, original complete token scan and explicit
  exclusion of the two token files.
- Whole new owner/external receipts, request/protocol/source-pin records and
  new environment metadata.
- A separately named TRANSPORT_PUBLIC_RECEIPT.json containing whole hashes and
  non-identity verification fields. It is explicitly a projection, not the
  original official API responses.
- RESULT.json and ARTIFACT_MEMBERS.json describing the exact bytes included.

Original API responses can contain real GitHub actors. Their original bytes
are kept only in private ephemeral job staging, not uploaded; durable retention
of those new raw API bodies is not claimed. The original build ZIP, extracted
ELF and original build files are also not uploaded again. Existing source/build
evidence is referenced by its public commit and hash bridge.

The full **new control** HTTP bodies are never scrubbed or rewritten. Credential
files are omitted as declared, rather than presented as original included
members. If known cleanup succeeded but packaging failed, a bounded unchanged
raw failure prefix may be copied after scanning every included payload for the
remaining test tokens. If cleanup is unknown, the control tree is not traversed.
Only known reaped-controller receipt files and pre-control metadata can be
published. Any privacy/capacity failure prevents claiming complete evidence.

## Success and limits

The wrapper's COMPLETE result is not self-authenticated official success.
Qualification also requires the official job terminal, full downloaded output
artifact and an independent original-byte readback. The three actual HTTP
servers must all be reaped, and the original P_ALL owner must prove no writers.

If it succeeds, this closes exactly a completed public F32 transaction followed
by a new process under the same test credential, after source deletion, with
stable original-journal inverse reconciliation; a new foreign credential is
refused. Shutdown is SIGTERM **after** completed API return. No timing SIGKILL,
abrupt crash, interrupted publication, fixed-B cold recovery, live pointer
rollback, model quality or production adoption is claimed.

No control has yet run. The artifact download API, allowed final delivery host
and this new environment are genuine execution gates still pending a future
sealed attempt; they are not proved by reviewing the source.
