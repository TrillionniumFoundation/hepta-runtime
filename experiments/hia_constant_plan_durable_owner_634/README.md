# Dedicated selected local durable HIA constant-plan MCP owner

This is an additive experiment descended from Runtime #634
(`1bbcff9b5565dabc882f03fdd48f7a924eb56ac4`,
tree `c05e0cb63a1d9df0d9978264ddbd457799282774`). It adds a different,
explicit **local** durable profile to that real Rust rmcp stdio sidecar. No
ordinary f8db catalog, Runtime process/authorization/JobRecord, production
owner, default producer, tool install, or execution/adoption route is changed.

## Original owner boundary

The original Runtime `hia_provider::canonical` and tool/key owner formula
exclude request arguments/profile from the key, so changed arguments under
the same key collide rather than selecting another job. Its
`hia_release_owner` physical implementation uses descriptor-relative
no-follow open, strict owner-private 0700/0600 modes and link counts,
immutable flock, current root/directory/lock inode verification, bounded and
pinned original binding reads and create-only binding fsync before launch.
A partial original binding is a refusal tombstone. These exact physical
routines and canonical JSON writer are extracted by `extract_owner.py`.
`owner_primitives.rs` is its generated checked-in projection; the extraction
receipt records exact original source and section hashes. Only three explicit
scope adaptations are made: a dedicated local directory, a narrow local
record trait (not the full production authority trait), and a reference to the
same extracted original SHA-256 syntax helper. The original Runtime
`FrozenOwner` requires the selected release, SSH/host, manager/lease,
authority, audit and ordinary tool contract; a local #634 sidecar cannot
legitimately manufacture that authority.

This independent private prerequisite keeps those physical safeguards and
original key formula, but deliberately does not impersonate an original
production owner, JobRecord, lease, installed registry, authenticated tenant,
or persistent service. It is Linux only: actual terminal publication uses
`renameat2(RENAME_NOREPLACE)`, not an overwrite or emulated atomic claim.

## Dedicated local profile and durable contract

`hepta.hia.experimental.agent.constant-divide-rust-mcp-durable-stdio.v1`
is an explicit different administrator selection. The exact original #1454
Worker, catalog and backend pins are preserved. The new locally derived
catalog adds a stable `request_key` to emit and verify, wraps their exact
original Worker result, and gives a compact separate describe result. Its
current digest is
`9ea86b86f628a1bc98a55de15210e94107de61e0ae5ee0c8855c6f69df7be333`;
the original ephemeral catalog is not interpreted as the new durable one.
The exact original catalog is still independently validated at the Worker
boundary. No original tool gains new authority.

The operator explicitly initializes an empty 0700 local state directory
once and records the returned store SHA. The create-only marker binds
physical root device/inode, owner UID, operator-selected store ID, exact
sidecar/Worker/catalog/backend, the separate durable catalog and local
source/solver/scratch/interpreter configuration. Serving mode validates this
original marker before reading a live Worker manifest. It never auto-creates
a replacement store. The source/scratch and durable roots must be separate.

Every durable call derives the exact original-style owner key
`hia-agent-<SHA256(canonical({tool,key}))>` and independently binds the
complete stable request/profile/store/catalog. It acquires the same original
physical per-key lock; if an original binding exists it must be unchanged.
It publishes the original local binding create-only, syncs file/directory
and verifies held root/lock before starting the actual Worker. There is no
replacement launch for an incomplete or malformed original binding, lost lock,
pending/partial terminal, orphan terminal, or changed request under the key.

Following actual proof admission the terminal includes exact Worker result
bytes (including inline immutable object/proof/canonical plan), original owner
digest, original request digest, store identity and result digest. A temporary
create-only private terminal file is synced, then atomically renamed no-replace
within the held directory, which is also synced and read back. An interruption
before terminal publication never permits a replacement launch. A surviving
partial terminal or pending file refuses. The same lock is held throughout
admission and terminal observation; actual cross-process duplicate calls
observe one original publication. The original blocking flock is retained;
this trusted local fixture is not an adversarial multi-tenant availability
or lock-timeout qualification.

Restart/retry on the same key independently rereads the complete exact
terminal bytes and original owner, verifies object, original exact decimal
wire→canonical plan bytes, original source, decoded plan, retained proof and
all result identities, then runs the independent original supplied-byte
checker on retained object bytes, **never the emitter**. The current full
shared fresh proof projection and original proof bytes must equal the stored
values. It checks the same terminal again before returning. A retained
malformed verifier refusal is independently rechecked; a retained rejected
emit returns the original rejection without any replacement producer.
The explicit response includes terminal/owner/request digests and replayed
state. Same-UID arbitrary destructive edits to a private store are not a
general tamper-proof security guarantee; the demonstrated controls show
rejection for the stated altered bytes, even with recomputed outer hashes.
No verified object is linked, run, adopted, or activated.

## Reproduction and actual scope

Use the exact original files from Hepta #1454
(`427e2c9b92d86b25272e38fc1ae7b28aa7049140`):
`worker.py`, `catalog.json`, `manifest.json`, `fixtures.json` from
`experiments/hia_x64_constant_plan_agent_selected_20261224`. Place them in
a disposable experiment directory alongside these source files without
modifying the reviewed working tree. Producer source is the separate clean
#1433 checkout, and the original dependency lock is exact Runtime #623.
The source extraction can be rerun against that exact checkout; the generated
bytes must match. Do not generate from a different production source and claim
the reviewed source relation.

```sh
python -I -B extract_owner.py --runtime /absolute/exact-runtime-623 \
 --output /absolute/new-owner_primitives.rs --receipt /absolute/new-extraction.json
sh build_sidecar.sh /absolute/pinned-rustc /absolute/locked-existing-deps /absolute/test/sidecar
python -I -B test_durable.py --source-root /absolute/clean-1433 \
 --solver-root /absolute/pinned-z3 --scratch-root /absolute/private-0700-scratch \
 --fixtures-root /absolute/new-private-0700-fixtures \
 --output /absolute/new-qualification.json --transcript /absolute/new-transcript.json
```

The actual test constructs explicit profile, original Worker/catalog/backend,
sidecar binary and store SHA/ID selection arguments, as in #634, plus
`--state-root`, `--store-id`, `--store-mode initialize|serve` and
`--expected-store-sha256 none|<original SHA>`. Initialization is a separate
one-shot operator command, not an MCP call. The actual tests use six
representative explicit v1/v2 plans including the large 64-bit power and
multiply-add variants, real MCP SDK and a separate restarted raw Node-relayed
connection, compare exact original object/canonical plan/proof hashes, and
verify same-key request conflict, simultaneous two-process ownership,
immutable terminal files and independent retained wrong-Core counterexample.
Controlled process interruption occurs only in a disposable private store;
no existing user or production record is touched. It preserves the actual
owner binding, observes no terminal, then refuses replacement. Separate
fixture controls alter terminal object, proof, plan and projection bytes,
recompute applicable hashes, simulate partial staged/binding records, lost
lock, orphan terminal, symlink and replaced root; the actual sidecar refuses.

The original source-derived physical Rust tests exercise the real no-replace
rename, interrupted staging and nonblocking FIFO/partial original owner
refusal in disposable fixtures. The reproducibility and sanitized receipts
record exact binary/lock/dependency/source/actual test hashes; private raw
transcript and original filesystem fixtures are retained separately. The
prior candidate and its initial observer failure are preserved in the private
receipt chain, not confused with the final hardened run.

This is a durable object-only local proof-custody prerequisite for a future
selected shipped Runtime owner, not an installed or production HIA self-host
claim. Ordinary registry/release integration, authenticated owner admission,
native journal/lease and JobRecord reconciliation, production authorization,
cross-platform physical ownership, and complete backend self-hosting remain
separate blockers.
