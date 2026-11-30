# Native weight-program owner

The three MCP methods weight_program_execute, weight_program_query, and
weight_program_read connect the native Rust program worker to an authenticated
runtime owner and private persistent artifacts. They do not modify the supplied
bundle, its live source model, an active model registry, or a trading service.

## Input and authority

Execute takes an absolute bundle path, its complete SHA-256, and one stable
request ID. The controller confines the descriptor to the currently configured
workspace roots, refuses runtime state paths and symbolic-link traversal, captures
at most 16 MiB, verifies complete bytes and final descriptor metadata, and retains
the snapshot. The authenticated owner comes from server context, never from a
tool argument. Every access requires the same owner and exact current policy.

The bundle contains the existing native core request, including complete
checkpoint bytes, an independent anchor, program, and verifier inputs. The core
strictly parses it inside the isolated worker. A bundle hash proves which bytes
were used. It does not establish how hidden activations were produced, that
labels are accurate, or that examples are independent holdout data.

F32 safetensors and the fixed-hidden F64 HeptaNeuron family remain distinct.
The F64 family permits only the 196 B/Q readout coordinates. Zeroing the 48
charge-related trunk weights is an upstream family choice and is not charged
to this family's readout ball. A future full-network family needs its own
native hidden forward, source binding and structural edit budget.

## Original request and completion

A stable receipt identity binds the authenticated owner, current policy, and
request ID. Its immutable intent additionally binds the input path, complete
bundle SHA and length, and named compiled source identities. The complete
request snapshot and intent become durable before the worker can start.

Identical execute calls verify and reconcile that original receipt. A changed
path, digest, or implementation conflicts with the original identity. A retained
intent without a terminal result remains unconfirmed; execute never starts it
again. No missing, corrupt, or interrupted record is repaired by synthesizing
a new successful result.

The retained controller owns its concurrency slot and effect admission through
worker completion, kill/reap and reader joins, and actual create-only publication.
RPC cancellation does not abandon that owner. The worker uses the existing
framed transport with an empty environment, root working directory, 60-second
wall deadline, and a 16-MiB complete reply bound. The worker itself applies the
inherited-min 768-MiB address-space, 25-second CPU, 64-file, zero-core and
16-MiB file-size limits, then the existing post-read syscall denylist.
This is not a claim of a complete operating-system sandbox.

A complete validated worker report is saved canonically. Accepted transactions
save the actual verified candidate bytes; rejected transactions save the exact
restored parent bytes. Kernel admission rejection and transport uncertainty also
receive a terminal record, with no invented undo or candidate artifact.
Publication uses Linux renameat2(RENAME_NOREPLACE) and directory fsync while
retaining the actual owner lease. A reader independently confirms directory
barriers before reporting a durable terminal outcome.

Pre-admission failures, such as a source outside current policy or a mismatched
input digest, do not create a request intent or run a worker.

## Bounded discovery and reads

Query verifies retained artifact commitments and returns at most 256 KiB:
status, original intent identity, a compact result summary, and complete artifact
pins. It does not insert a 16-MiB worker report into an MCP tool reply.

Read requires both the terminal manifest SHA and selected artifact SHA from
query. It rehashes the complete selected artifact and returns exactly the
requested 1..65536 bytes, with range and complete commitments. Stale identities,
corruption outside the selected page, and crossing the artifact boundary fail.

The private store has four in-flight slots, a 1-GiB byte budget, and 32 retained
receipt directories. Pending stages count toward those bounds. There is no
automatic eviction, re-execution or production activation. Expansion of these
prototype storage bounds is a separate capacity decision.

## Qualification scope

Unit fixtures inject worker replies solely to test controller ownership,
idempotency, artifact integrity, and cancellation. They are not native execution
or scientific qualification. The real-process qualification uses the actual
Runtime executable, actual checkpoint bundles, the actual resource limiter and
post-read guard, and verifies complete reports against prior independently
checked native results. Authenticated HTTP MCP qualification is recorded separately; the ephemeral stdio owner is refused.
Neither kind of engineering qualification is new model-quality evidence.

Native planner integration and a full-network structural-edit family remain
separate work. A numeric proposal must pass the same immutable candidate and
verifier path; it is never an authorization to publish a live model.

## Directory durability boundary

The configured Runtime state must already exist as the installed canonical private directory. This owner never creates or repairs that administrator state hierarchy. Before using the receipt root, both creation and observation synchronize each directory from the receipt root through the state and its ancestors to the filesystem root, at most 128 directories. Any failed open or fsync refuses the operation before a positive durability claim. Intent and terminal publication retain their separate child and parent fsync barriers. This contract assumes filesystem fsync semantics and no out-of-band administrator rename or mount replacement; it does not claim resistance to those external changes.
