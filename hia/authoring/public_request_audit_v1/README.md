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

The public map cannot provide owner, path, file descriptor or worker identity.
The private context is a composition capability; the packet component does not
establish or authenticate a kernel lease by itself. The original daemon still
checks the actual worker lock, shared state, private directory and record modes,
inode/root/anchor binding, ticket ownership and query deadline.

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

## Remaining production work

The root transport must provide the trusted owner and lifetime context, enforce
actual independent worker leases, and share one audit owner across admission,
completion and metadata observation. Its admission/completion path must cover
all existing root routes. The three metadata queries must remain exempt from
self-auditing. Result framing, scope annotations, cancellation, stale-generation
handling, shared-state growth and native query/retention behavior still need
complete integration and execution before route registration.

The embedded HIA worker service's own audit records do not establish those root
properties. No registry count, old pin, complete cold, installed, production,
whole-runtime or legacy-retirement qualification is changed by this attachment.

The original target sources in `target/` are complete Git blobs from migration
target `0d6496483b0119bc8a55ee08779ac4e4d4ec0366`, verified against
`native/migration_target.json`. They preserve the actual target contract rather
than substituting the current root server's different source identity.
