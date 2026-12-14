# Root request audit integration

This attachment starts the actual root request-audit integration for
`request_history`, `request_archive` and `usage_stats`. Its current generated HIA
components implement the closed public parameter maps and the exact private
query packets consumed by the existing native audit daemon. They are not yet
selected as public routes. The root registry remains 39 of 136 tools.

## Implemented boundaries

`public_request_audit_params_v1.hepta` owns the canonical-map projection. History
and archive accept only optional `after_id: String` and `limit: u16`; missing and
null limits become 32. Usage accepts an empty object. Unknown fields, wrong
types, duplicate canonical keys and malformed canonical input are refused.
Complete retained Unicode, number and diagnostic functions remain unchanged.
The entire previous parameter module is recoverable through a checked inverse.

The result starts with a 256-byte `RQAPR001` header. It carries operation 3, 4 or
5, effective limit, cursor length, and separate non-null presence/raw-value
fields. Decoded cursor bytes follow the header. Typed deserialization remains
separate from the business range: a representable `u16` such as 33 is admitted
by the parameter owner and refused by the query packet owner.

`public_request_audit_query_packet_v1.hepta` joins that result with two private
inputs: the existing `HROWR001` owner projection and a transport-owned context.
It enforces limit 1 through 32, the exact 64-byte lowercase hexadecimal cursor,
explicit native stdio scope, descriptor/worker/generation shape, and the original
three-second archive/usage deadline. Encoding preserves the supplied original
deadline. It emits `HIAAHQ01`, `HIARQY02` or `HIAUSQ02`, including every reserved
zero byte and the exact root-path, owner, lease and clock fields.

The original protocol permits the controller process to hold a real worker
lease. Packet construction preserves that case. The daemon authenticates the
actual lock owner through `F_GETLK`; PID inequality is not a substitute.

The public map cannot provide owner, path, file descriptor or worker identity.
The private context is a composition capability; the packet component does not
establish or authenticate a kernel lease by itself. The original daemon still
checks the actual worker lock, shared state, private directory and record modes,
inode/root/anchor binding, ticket ownership and query deadline.

`public_request_audit_query_response_v1.hepta` owns complete private response
framing and slot/generation checks. It preserves the entire success or error
body. On the serialized history channel it can identify and drain a valid
predecessor response. On an archive/usage private capability, a mismatched
generation is refused. Empty peer closure, malformed control frames, reserved
bytes, invalid status/reason combinations and truncated buffers are refused.
It never converts a closed peer to success or refreshes a query deadline.

## Current native evidence

`diagnose_native.py` freshly compiles both complete new components, the complete
retained daemon session, and a private observation of its protocol entry. The
entire original session source is first reproduced by its complete author.
Only the observation entry changes; every original protocol/helper function
remains byte-for-byte present and the complete source inverse is checked.

The gate compares full native output bytes, checks guard-page buffers and source
custody, and tests the actual retained HIA daemon's accept/refuse behavior. It
uses the explicitly identified current development compiler with the retained
20-second compiler call and 1 MiB output/workspace limits. The complete original
loader guards are retained. This is a development component gate, not the
original complete cold or installed gate.

The first run detected incorrectly encoded path words in the **private test
entry**; the real retained daemon rejected those packets. The corrected entry
uses the exact `/private/state` bytes. That failed attempt is not a pass.

## Complete native owner execution

`build_daemon_native.py` freshly compiles the existing 21 audit roles and the
original HIA ELF packer with the explicitly identified current development B3.
It executes the HIA packer and independently reconstructs the entire result
from the complete original mechanical template, relocations and all fresh
role bytes. The original 20-second/1-MiB compiler-call bounds and 16-MiB packer
product bound remain unchanged. A disconnected partial build is recorded as
interrupted and contributes no successful result.

`diagnose_daemon_native.py` freshly compiles the three query components and
runs the complete real native daemon with original unmodified external socket
observers. It uses real private directories, sealed memfds, `SOCK_SEQPACKET`,
`SCM_RIGHTS`, actual controller and independent-process worker leases. It
checks durable Unknown admission before completion, active/completed/failed/
unknown observations, owner-isolated cursors, stale completion refusal,
worker cancellation, original deadline refusal and byte-exact response bodies.
The retention campaign admits 129 records for one owner and one for another:
128 remain in that owner's hot history, all 129 remain in its archive, usage
totals include them, and the metadata queries do not audit themselves.

The first live campaign exposed a wrong **new test expectation**: the frozen
Rust `metadata_query_public_error` deliberately maps non-deadline archive
errors to its exact generic unavailable text (native reason 38), while history
retains its cursor-specific error (reason 33). Both are now checked exactly.
The second campaign incorrectly used the original successful-reply observer
for a deliberately invalid private worker capability. The original private
protocol closes that peer without a reply; the current test requires exact EOF
and verifies HIA refuses it as a result. Both failed campaigns remain failed.

These executions do not claim a Rust executable differential, root lifecycle
integration, scope annotation, route registration, original cold admission or
installed qualification. They establish actual component and daemon behavior
needed by that integration.

## Native stdio scope annotation

`author_scope.py` derives the actual stdio metadata annotation from the complete
retained HIA Value canonicalizer and the complete frozen
`target/src/mcp/runtime/caller_scope.rs` owner. It changes only the canonical
entry and one explicit serializer branch, retains every other original function
exactly, and verifies the complete original source inverse. The entire original
author and its transitive source closure are replayed and checked against the
runtime source binding before generation.

The new HIA component overwrites the five stdio scope fields and moves an
existing root retention object's `per_session` value to `per_owner`, including
null, false, zero, nested values and an existing destination. Duplicate decoded
keys retain the original last-wins semantics. The original Unicode, integer,
finite binary64 and shortest-number owners remain unchanged. An internal scalar
tag emits inserted false values; the original decoder cannot produce that tag.
The trusted root must select this stdio-only owner. The public JSON carries no
scope or authenticated-authority selector.

The private ABI accepts at most 65536 input bytes, exactly 524288 output scratch
bytes and 2097152 workspace bytes. The output scratch includes the original
preflight's worst-case hash table for a full-size input; it does not increase
the business result limit. The component counts the complete escaped MCP
CallToolResult, including `resultType: complete`, and rejects a wire result
larger than 65536 bytes. Both exact-boundary acceptance and immediate overflow
were executed with ordinary text and escaped quote data.

`diagnose_scope_native.py` freshly compiles the component and an independently
bounded complete original canonical reference with the actual current development
B3. The original compile-call 20-second/1-MiB limits and complete original loader
guards remain unchanged. Its campaign covers 197 actual calls, 58 complete
comparisons and 17 boundary controls. It reexecutes annotation on all 31 successful
bodies from the retained complete live-daemon report; those are explicitly frozen
test inputs, not a claim that the daemon is rerun in this scope gate. Wrong
capacities refuse before output writes; non-object values, malformed JSON,
invalid UTF-8, excessive depth and nonfinite numbers refuse.

The complete current native report is
`DEVELOPMENT_STDIO_SCOPE_NATIVE_REPORT.json`. `scope-native-evidence/INDEX.json`
and its content-addressed shards retain every original call input/result,
both complete compile input/output/receipt streams, fresh images and the
original-guard loader derivative. Every retained file is independently decoded
and checked against its actual run bytes before checkpointing. This remains a
development comparison with the original HIA Value owner and the frozen Rust
field-transformation contract; the original Rust crate is not executed.

The generated scope source has 61 functions, 958 blocks and 4102 operations.
Its source SHA-256 is
`695fc869a8a0bcae27009ea5801c1b933aa33d02554bf1b4e7015468f7b493c6`.
The actual native image is 340666 bytes with SHA-256
`dbfa988bfc0673c55d202dddd2dd03fe0ae0d2ccc21041b8ecdc619fa2cecb8a`.
Root scope integration, unified request admission/completion, public route
registration, original complete cold and installed admission remain unqualified.

## Native query transport and concurrent private capabilities

`author_transport.py` now derives a query-only root composition facade over the
complete retained HIA audit transport. All 47 original policy/helper functions
remain present. Two scratch-address regions relocate into a 262144-byte private
workspace; a checked whole-source inverse restores the complete original HIA.
The complete original author and transitive source closure are replayed against
the runtime binding. The new entry accepts already constructed private query
packets, completed mechanical syscall results and explicit cancellation.

The facade retains the original channel lock, `socketpair`, `sendmsg`,
`SCM_RIGHTS`, `poll`, receive, close and reply-identity state machines. Archive
and usage use the original caller-established three-second total deadline. The
entry does not renew it. Cancellation consumes the completed mechanical action
before cleanup, preserves every already emitted close operation, and releases
the legacy channel lock where required. A cancelled or failed query exposes no
success body. The private facade does not establish a kernel lease or choose a
public authority.

`diagnose_transport_native.py` freshly compiles six complete components:
the facade, its complete relocated original reference, parameters, packets,
response projection and stdio scope. It executes the complete previously built
21-role native audit daemon after independently reconstructing its entire ELF.
The current native run has 2048 actual calls, 834 real mechanical actions,
827 complete original-state/action comparisons, 76 cases and 16 boundary
controls. Every normal resumed transport action and private state is compared
with the independently compiled complete original transport. Terminal framing
and an explicit completion marker are the declared facade differences.

The real concurrency campaign sends 65 private usage queries before observing
the first reply. Every query shares slot zero's actual controller-owned kernel
lease and has a distinct generation and private reply capability. All succeed;
the complete send/receive interval is 850814768 nanoseconds, inside the unchanged
three-second deadline. Expired original deadlines, wrong worker identity,
missing leases and cancellation at three different descriptor-lifetime points
are exercised. Every created private descriptor is closed. Two original
admissions remain exactly two durable records after the metadata campaign.

The complete report is `DEVELOPMENT_QUERY_TRANSPORT_NATIVE_REPORT.json`.
`transport-native-evidence/INDEX.json` and its content-addressed JSON shards
retain every original file from this execution, including fresh compile
inputs/outputs/receipts, the native images, all component calls, actual daemon
wire observations and complete report. Every decoded artifact is checked
against the actual execution bytes before checkpointing.

This establishes that metadata queries can use independent capabilities without
occupying active admission rows. The retained daemon's original 32-row profile
is unchanged; the separate growing root profile is described below. The legacy
history channel also requires explicit root serialization
when callers share a process: POSIX record locks belong to that process, so
they do not serialize independent tasks within it. The new facade and complete
component pipeline are executed; public root registration remains pending.

## Native growing ordinary-admission owner

`author_capacity.py` now derives a separate root owner from the complete original
21-role daemon. It replays the entire original author closure, verifies every
original source against the source binding, and checks a complete source inverse.
Six HIA roles change: session, leases, history, retention, archive query and batch.
The other 15 complete role sources remain exact. The original worker-service
profile and its fixed table remain unchanged.

The root profile uses initialization magic `HRAAUD02` and shared profile marker
`HRACTB01`. Its sealed two-MiB memfd still establishes the root identity and
actual kernel leases. It explicitly advertises no legacy shared-ticket ABI.
Ticket custody and the complete receipt mirror instead live in private root
state, initially with 32 rows. An authenticated pre-admission continuation grows
both tables by doubling, using a mechanical mmap/copy/rebind/unmap action. HIA
owns the capacity decision, complete row relocation and new-row initialization.
Allocation failure retains the old mapping and refuses the admission. The
only arithmetic ceiling is the address-space overflow guard; no new request
count policy replaces the frozen Rust target's dynamic `ACTIVE` HashMap.

The complete mechanical source has a checked inverse to the original carrier.
Growth preserves and rebinds the same sealed memfd before releasing the old
mapping. Every active-ticket scan, read-pin scan, lease-loss transition and
receipt write uses the current table base and capacity. The original 32-item
metadata page limit, eight-item batch and 128-record hot retention stay intact.
`CAPACITY_TARGET_RELATION.json` records the exact complete frozen Rust source
and dynamic registry declaration; it does not claim a Rust executable run.

`build_capacity_native.py` freshly compiles all 21 roles and the complete HIA
packer with the actual current development B3. Its whole-source inverse to the
retained original builder is recorded in `CAPACITY_BUILD_DERIVATION.json` and
checked on each run. The original 20-second/one-MiB compile-call limits, complete
loader guards and 16-MiB packer product bound remain unchanged. The actual HIA
packer emits an independently reconstructed 2271933-byte root ELF with SHA-256
`1f8e9a477ad2b9d3ae8ee28cf687262f32d347c1438336e37786860c09bdbab0`.

`diagnose_capacity_native.py` executes that ELF and real ordinary admission
packets. The current campaign admits 199 requests and explicitly completes 198,
with a maximum of 67 simultaneously active requests. Capacity grows through
32, 64, 128 and 256. Three actual mapping moves are observed read-only through
the child process's memory; every previous complete ticket and receipt row is
byte-equal across each move, including inactive rows and read-pin custody.

A separate real process owns slot 65's kernel lease. Its exit makes the request
Unknown, and a late finish is refused. Slots 66 and 67 pin the same earlier
record through 129 further ordinary admissions. Releasing one pin still retains
that record; after the second is released, a subsequent admission evicts it from
the hot cache while its exact durable archive bytes remain. Duplicate live-slot
admission, wrong-generation completion and a cross-owner retained-read target
are refused. Final usage has 155 completed, 22 failed, 22 unknown and zero active
requests, totaling all 199 admissions. Metadata requests are not substituted for
ordinary admission evidence.

The complete reports are `DEVELOPMENT_CAPACITY_BUILD_REPORT.json` and
`DEVELOPMENT_CAPACITY_NATIVE_REPORT.json`. `capacity-native-evidence/INDEX.json`
and its CAS shards retain all 1825 original files from the actual build, passing
campaign and first failed observer attempt. Every decoded file is independently
checked against its original execution bytes. The first observer incorrectly
tried to reuse a process after an invalid initialization; the retained owner
correctly replied with protocol reason 1 and exited 65. Its exact failed bytes
and observer source remain in `CAPACITY_NATIVE_FAILURES.json`. The corrected
observer separately requires that exit, without changing production behavior.

This executes growing ordinary admission and retention custody in the root
owner component. It does not establish unified root dispatch integration,
trusted root initialization, root history serialization, public registration,
original complete cold or installed admission.

## Native root admission and completion decisions

`author_lifecycle.py` derives a private root request lifecycle owner over the
complete retained transport. All 47 original HIA functions remain present and
the complete imported source has a checked inverse. The new source independently
extracts all 136 canonical tool names and their read-only annotations from the
complete frozen `server.rs`, checks the full original catalog, and checks the
exact migration target tool set. The retained complete `request_results.rs`
is the original target Git blob, not an edited contract summary.

The lifecycle accepts a trusted private root context and owner projection. It
constructs ordinary admission before dispatch, consumes the complete actual
daemon response, and binds the returned request identity to the later finish.
The three metadata tools remain exempt. Unknown names canonicalize to
`_unknown_tool`. Cancellation takes precedence over every other completion flag
and produces Unknown. A complete successful result produces Completed; an
invisible or read-only failed request produces Failed; other uncertain outcomes
remain Unknown. These decisions use the original wire codes, 0, 1 and 2.

`host_list`, `host_health` and `effective_config` require a separate physical
result-admission continuation before dispatch. Their retention completion must
also precede audit finish. This component does not fabricate either storage
operation: its execution gate uses explicit private admission-failure controls
and requires that dispatch remain unavailable. Physical result storage and its
root integration are still outstanding. A dropped actual future releases its
lease and cannot subsequently finish. Failed audit durability preserves the
complete actual refusal instead of exposing a success marker or a retry action.

`diagnose_lifecycle_native.py` freshly compiles the complete new source with the
current development B3 under the unchanged 20-second/one-MiB compile limits.
It reconstructs the full growing daemon from its original build receipts,
images and mechanical prefix, then executes the real owner. The current campaign
has 751 native component calls, 120 ordinary admissions and 115 explicit
completions. It holds 67 ordinary requests active together while reserving a
separate real metadata lease. Every emitted begin and finish frame is compared
byte-for-byte with the complete original wire encoder. All 136 canonical names,
unknown names, 48 completion-flag combinations, duplicate finish, actual lease
loss, future destruction and invalid private inputs are exercised.

Final durable counts are 73 completed, 12 failed and 35 unknown, with zero
active requests. The three required result-admission failure cases, one lost
lease and one dropped future account for the five admissions without explicit
successful completion. The native source is 234674 bytes, with 65 functions,
754 blocks and 4284 operations. Its actual native image is 293627 bytes with
SHA-256 `8807b02da397079ca7ca82ab215932a9440981879762fe62267b15e860a910ae`.

The full report is `DEVELOPMENT_LIFECYCLE_NATIVE_REPORT.json`.
`lifecycle-native-evidence/INDEX.json` and its CAS shards retain all 4875 original
files from the passing run and the first failed observer attempt. Every decoded
file is checked against its complete execution bytes. That first observer
incorrectly released its metadata lease; the original owner correctly refused
the subsequent query. `LIFECYCLE_NATIVE_FAILURES.json` retains the complete failed
observer and report binding. The corrected observer reserves its metadata slot;
the production HIA is unchanged. `LIFECYCLE_SOURCE_FAILURES.json` also preserves
the initial source that exceeded the original 16-block-argument budget. The
author now separates validation phases without increasing the budget.

The lifecycle policy and actual daemon interactions have executed. The root
frontend, syscall bridge, physical result storage and public route registration
have not yet been connected by this attachment. Original complete cold,
installed and whole-runtime qualifications remain false.

## Unified native ordinary and metadata transport

`author_root_transport.py` now composes ordinary begin, ordinary finish, history,
archive and usage over the complete original HIA transport. The private root
protocol is `HRATRQ01`, version 2, with completed-action continuations
`HRATRS01` and cancellation `HRATRC01`. The root supplies the trusted channel,
audit descriptor and lifetime context; public JSON cannot select them.

The separate growing profile replaces exactly two original stale-slot
comparisons in `received` and `history_received`. Their mathematical address
limit matches the growing owner's table domain. All other original transport
functions, including framing, reply identity, locks, private descriptor custody,
polling and three-second metadata deadlines, remain complete. Every imported
function and both changed comparisons have a checked whole-source inverse to
the unchanged original transport. Ordinary refusals preserve the entire actual
512-byte daemon reply. Cancellation exposes no success body.

`diagnose_root_transport_native.py` retains the entire lifecycle campaign through
a checked source inverse, freshly compiles the lifecycle, new facade, growing
reference and original legacy reference, and executes the complete growing
daemon. Begin, finish and all metadata exchanges now use actual HIA syscall and
relocation plans. Python performs the bounded mechanical actions and records
the results. The campaign executes 3879 native calls, 1429 actual mechanical
actions and 1425 complete reference action/state comparisons. It executes 122
ordinary admissions and 116 explicit completions, with 67 simultaneously active
requests. Final durable counts are 74 completed, 12 failed and 36 unknown, with
zero active requests.

Two actual cancellation cases leave prior replies on the shared channel. A
512-byte ordinary reply for slot 65 and a 6100-byte history reply for slot 66
are subsequently drained before the current caller receives its own response.
The independently compiled legacy reference refuses each high-slot stale reply
at its original failure continuation; the growing reference and facade both
continue the receive. The original expired-deadline refusal and exact message
are also executed. Invalid private packets and wrong buffer capacities refuse
without writing caller output or emitting a syscall plan.

The new source is 181991 bytes with SHA-256
`c9451b6111ab7b862cb235d447f48f5c04ef77f5c933acb84843fc4ff27a3d39`.
Its actual native image is 233227 bytes with SHA-256
`aeaf330310448d9e9b30b72fb8f08151a0c92aca55690ffb90f9af824986ab77`.
`DEVELOPMENT_ROOT_TRANSPORT_NATIVE_SUMMARY.json` records the material results.
The full 3814693-byte report and all 8796 original execution files are retained
in `root-transport-native-evidence/INDEX.json` and its CAS shards; the complete
report key is `pass/REPORT.json`. Every artifact is independently decoded and
compared with its full actual execution bytes before checkpointing. The
source observer derivation and its original complete lifecycle inverse are in
`ROOT_TRANSPORT_OBSERVER_DERIVATION.json`.

This executes unified transport as a component pipeline. The root process still
must establish and own its actual audit channel, serialize ordinary/history
exchanges within that process, retain each real task's context and call the
pipeline from every public dispatch. Physical result storage, public query
registration, original complete cold and installed qualification remain pending.

## Remaining production work

The root transport must provide the trusted owner and lifetime context, enforce
actual independent worker leases, and share one audit owner across admission,
completion and metadata observation. Its admission/completion path must cover
all existing root routes. The three metadata queries must remain exempt from
self-auditing. Root scope annotations, cancellation/response ownership and
complete root integration still need execution before route registration.
The separate root owner now executes growing ordinary admission beyond 32;
metadata private capability capacity has also executed beyond 32. Root history
serialization and unified admission/completion are still required. The target's
queue time consumes the original query deadline.

The embedded HIA worker service's own audit records do not establish those root
properties. No registry count, old pin, complete cold, installed, production,
whole-runtime or legacy-retirement qualification is changed by this attachment.

The original target sources in `target/` are complete Git blobs from migration
target `0d6496483b0119bc8a55ee08779ac4e4d4ec0366`, verified against
`native/migration_target.json`. They preserve the actual target contract rather
than substituting the current root server's different source identity.
