# Public native HIA Worker routes

This source adds the complete eleven-tool HIA catalog to the native public MCP
pump. Public selectors 23–33 dispatch through gateway 98, the owned persistent
service transport 99, and the pure response validator 100. The service receives
the original startup configuration bytes and their digest; the public process
continues to own the two original controller locks.

The service borrows duplicated open-file descriptions for both controller lock
files. Its HIA state verifies descriptor and canonical path identity, owner,
mode, link count, and an independently opened conflicting lock before accepting
the borrowed description. It closes its own descriptors without unlocking the
parent. The standalone state path keeps its original lock acquisition policy.

The public transport preserves one service instance for its session. Active
cancellation is encoded by the HIA gateway, sent after any already-started
request frame, and drained through the original service protocol. A queued
cancellation does not claim the service or launch a Worker. Original public
request cancellation suppresses the cancelled caller response. On EOF the
transport preserves leader identity with `waitid(WNOWAIT)`, terminates its owned
process group, and then reaps the leader.

## Frozen execution evidence

`qualification/public_hia_worker_v1/evidence.tar.gz` contains 281 deterministic
members with complete byte identities. It retains the original reports,
requests, responses, traces, the original full-scenario qualifier, the current
restart and cancellation qualifiers, all 40 distinct durable Worker jobs, and
the exact source and image construction records. The accompanying summary is a
scope receipt; no original report was rewritten to a passing result.

The fixed public ELF is 60,768,256 bytes with SHA256
`cb69278bbfc2f051e9ca754e2ca677518d738a2835e353213c9450c5b35a3b50`.
The public graph, linker and outer packer used the original development B3
compiler (`bfd603dd2b40974d2083b567b4295fb3975938da8435dd636514fc197c485de0`).
The embedded service has separate construction provenance: its fixed original
service supplied 23 unchanged roles, while the inherited-controller state and
original service packer were compiled through the recorded native `div-word`
seed chain. The archived component receipt binds every retained role and the
complete reconstruction. These 152 physical images do not constitute a fresh
source build of every embedded service role.
The original immutable eleven-tool scenario made 39 schema-checked calls; with
the two preliminary calls, the observer recorded 41 completed or rejected
original-operation observations. It observed the actual installed native
Worker executable and checked each complete report against its request,
public response, durable output, and terminal witness.

A fresh public process replayed a completed mutation using byte-identical
configuration and the same persistent state. Its response and original job
were unchanged; it launched no replacement job and did not change the original
stdin, stdout, stderr, exit record, or terminal witness. Separate active and
queued cancellation, peer completion, controller lock retention, EOF cleanup,
and unrelated-process survival observations passed on this same fixed ELF.

## Remaining qualification boundaries

The original full-scenario observer next requested generic `process_read` and
received `Unknown tool`. Its original `end_state: FAIL` and unassigned final
status remain in the archived report. The separate restart and cancellation
observers likewise record the missing generic `process_status` and
`process_list` routes. The HIA-only receipt does not qualify those tools.

The inner HIA job audit and outer Runtime job audit still need a shared
cross-process partial-append ownership protocol. Ordinary complete JSON lines
do not qualify this concurrency property. Whole cold construction, installation,
new compiler tuples, non-Linux public execution, production activation, and old
stack removal are also outside this fixed-image receipt.

The source relation retains all 1,554 preceding current-catalog inputs and the
nested original 1,539-source / 296-native-member historical domain. New source
tuples and default-builder transformations are admitted separately; an old
reader passing on its physical historical inputs never qualifies the new public
routes or their fresh build.

The current default source builder separately requires an explicit service
compiler source and complete native cold receipt. Its adapter and compiler
reference are fully bound source members. That admission keeps the original
public graph compiler unchanged and uses the current compiler's original
`compile_stage` for the 64 service images. Its independently recorded source
build produces a different service image; the fixed-image execution evidence
above does not qualify that image or a new public executable containing it.
