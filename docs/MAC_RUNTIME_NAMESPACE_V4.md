# V4 operator namespace routing: candidate contract

This source candidate adds a durable route journal, a separate private stdio
gateway and explicit native Runtime child roles. It leaves the existing Mac
Runtime v3 upgrade protocol unchanged.
It is not an installation or rollback qualification.

## Implemented boundary

`deploy/mac_runtime_namespace_v4.py` uses the exact existing
`mac_runtime_upgrade.py` filesystem helper and its pinned dependencies. It
opens private directories without symlink traversal, checks directory and
owner-lock identities, uses an exclusive owner lease, and publishes bounded
journal records with file and directory fsync.

A route intent binds the original operation, key, canonical original
argument bytes and digest to the endpoint generation, controller-state
directory identity, host alias, SSH target, remote job root, binary digest
and configuration digest **before** the dispatch adapter is called. It also
binds the remote platform, boot-session UUID, actual job-root device/inode
and descriptor-observed ancestor identities. Aliases which refer to the same
root or an ancestor of another root are rejected. The
complete original response bytes and job identity are retained after a
successful observation.

The journal cursor and contiguous hash chain must agree. Missing files,
partial cursor publication, a substituted directory or lock, malformed
records, changed requests and cross-generation retry requests refuse.
These checks do not claim protection from a fully privileged actor rolling
back every trusted subject and its external manifest together.

An accepted key returns its retained response. An uncertain key can only
invoke the adapter's original-route reconciliation method. It cannot call
the new-effect dispatch method again, choose the currently preferred
generation, or fall back to another endpoint. A timeout before acceptance
can therefore remain unavailable; it is not treated as permission to try
again.

The authority is single-threaded and process-bound. A second process cannot
own its lock while the original owner holds it. Crash and EOF release only
the operating-system lease; they do not delete route history or convert a
pending request into a fresh one.

## Legacy-key admission remains an independent requirement

An empty new journal cannot prove that an older controller never accepted a
key. The default `LegacyAuthorityUnavailable` rejects every new-key
submission. Changing generation, changing key, or starting with an empty
controller state is not an absence proof.

The dispatch entry requires a separately qualified authority to establish
new-key eligibility. The test authority is an inert fixture with explicit
known history; it is not a producer of production evidence. No configuration
flag or caller-supplied Boolean enables a production absence claim.

Before deployment, an actual adapter must account for pre-existing keys in
the retained old namespace or refuse ambiguity. The Linux predecessor
scanner and the unconfigured legacy mode are not silently treated as this
Mac adapter.

## Recovery surface

The recovery role rejects all new-effect submissions. Its management
allowlist currently contains only `process_status`, `process_read` and
`process_wait`, each bound to a retained original key, original host and
job ID. PTY admission/input, file operations, shell execution, HIA mutations,
cancel and retire are denied by default. Cancel and retire need a separate
explicit authorization protocol before they can be added.

The explicit native `--operator-namespace-role-v4 recovery` role exposes only
these three management tools and `process_observe_original_v4`. Admission is
checked at the actual `call_tool` entry before audit publication or router
dispatch. Resource reads, subscriptions and other tool classes are closed.
The `production` child additionally exposes `process_start`; its v4 path uses
the existing no-relaunch native entry. Without this explicit flag, ordinary
Runtime behavior is unchanged and the new observer is hidden.

`deploy/mac_runtime_namespace_v4_gateway.py` is a separate stdio-only entry.
It owns the journal lease and pinned child processes through
`mac_runtime_namespace_v4_stdio.py`. Every child has an exact binary/config
digest and file identity, its own private stream archive, and an explicit
role. MCP responses require exact integer request IDs and exactly one of
result/error. An unknown RPC closes that original child; it is never sent
again. Reopening an already used generation selects a recovery child.
One tool call uses the same 30-second deadline, bounded by the session, for
its first image/configuration check, RPC, second check and final response
encoding. Neither the RPC nor a late successful response resets that clock.
Unmodified endpoints and writers bypassing this entry are not protected.

The gateway's default new-key authority is still closed. There is no CLI,
environment or manifest Boolean that enables fresh legacy-key eligibility.
Existing accepted keys replay retained response bytes. Actual observation
and management verify the native receipt's original job, host, SSH target,
remote directory, key and full request digest. A missing journal, missing
native record or changed binding remains unknown/refused.

## Fixed input and receipt capacities

The v4 path accepts at most 65,536 bytes of normalized native request JSON,
including explicit defaults and the original key. This check occurs before
native dispatch. Native `process_start` and observation in the explicit v4
roles return `hepta.operator.bound-receipt.v4`, limited to 8 KiB. It binds the
six original job identity fields and a SHA256 of the complete native result.
The producer first compares the complete job argv, cwd, environment keys and
full native request digest. The digest covers stdin and all request fields.
The compact receipt does not echo argv, stdin or arbitrary launch/status
detail; it explicitly reports `binding_only=true` and
`execution_state_included=false`. Its raw-result digest is a producer binding,
not a claim that the complete raw result was independently archived.

This avoids accepting a large argv which can start successfully but can
never fit a later reconciliation response. The ordinary Runtime response
schema is unchanged. Existing read/status/wait operations retain their
separate output bounds. In particular, `process_read` retains the original
16 KiB limit for **each** of stdout and stderr. The adapter and child transport
both allow 1 MiB of management-response JSON, independently of the 64 KiB
request and 8 KiB compact-binding limits. Two full streams need up to 256 KiB
just for hex and escaped text; framing cannot reuse the request limit.
Complete native and gateway response frames, including their newline, have
a separate bound of six times 1 MiB plus 128 KiB and 8 KiB. Six covers JSON
string escaping per input UTF-8 byte; the full gateway request allowance
covers its echoed request ID, and 8 KiB covers the fixed MCP envelope. Exact inner
and outer boundaries are tested separately, including their first refused
byte. This does not enlarge the native stream read size or tool allowlist.
An oversized observation is refused, never replayed as a start.

The native role verifies the existing controller owner locks and directory
identity. The gateway offers EOF to every owned child, then performs bounded
termination/wait of those exact children only. A session expiration cannot
be converted into a successful RPC. Complete raw stdin/stdout/stderr and an
owner receipt record natural EOF, forced termination, waiting and any capture
loss. Closing a controller is not permission to cancel its durable jobs.
SIGTERM and other non-recoverable Python termination exceptions propagate
through original dispatch and child cleanup. A failed unknown-record or
cleanup-receipt write is retained as the exception cause; it cannot turn the
original termination into an RPC error and resume accepting requests. The
durable intent remains uncertain when its final outcome cannot be recorded.

Source implementation and inert process controls do not establish that a
newly compiled native controller completed an actual handoff. Exact candidate
Rust tests, a new binary, real private native observation, controller exclusion
and EOF/handoff evidence remain required before making that claim.

## Cross-reboot and production admission remain open

The remote proof is boot-bound. A reboot changes its boot-session UUID, so
the current endpoint binding rejects that route. Cross-reboot management
availability is **not qualified**. A later protocol must reconcile the same
original owner and durable history through a separately verified read-only
rebind; replacing the generation/key, deleting fences or silently adopting a
new directory is not that protocol.

The current gateway stages only durable process management. A production
cutover also needs qualified legacy-key ownership, a versioned v4 deployment
policy, actual controller handoff and an explicit treatment of the remaining
MCP tool classes. Merely isolating HIA artifact directories is not operator-job
isolation. Native before/after directory observations do not claim protection
from an administrator replacing all trusted namespaces during an effect.

## Controls and limits

Run the new focused controls from the exact candidate checkout:

```sh
python -I -B tests/mac_runtime_namespace_v4_tests.py -v
python -I -B tests/mac_runtime_namespace_v4_native_tests.py -v
python -I -B tests/mac_runtime_namespace_v4_stdio_tests.py -v
python -I -B tests/mac_runtime_namespace_v4_namespace_tests.py -v
```

They use private owned directories, real fsync and flock, inert fixture
effect files, and bounded child processes for crash and EOF controls.
They cover durable intent before dispatch, reply loss both before and after
a fixture effect, immutable same-key routing, changed arguments, missing or
partial history, cross-route results, missing/replaced locks and namespaces,
owner exclusion, recovery allowlist closure and no-new-effect refusal.
They also cover native-format inner/outer binding, alias overlap, exact input
capacity, actual pipes and flock with an inert Python MCP fixture, malformed
RPC IDs, simultaneous result/error, lost reply, EOF owner handoff, changed
image identity and a late response after session expiration. They also send
actual SIGTERM during an inert accepted dispatch, including
a failed unknown-record write, and require exit, no later queued RPC and the
owned child's confirmed EOF/wait. Cleanup failures cannot replace the original
termination exception. These Python controls do not execute Rust or contact
a production endpoint or HIA program.
Sibling native tests exercise the real server allowlist and compact receipt
producer under the repository's isolated nextest runner.

A successful result must remain scoped to the journal and dispatch-contract
controls. The full native Runtime gates, actual routing integration,
qualified legacy-key lookup, independent recovery-owner lifecycle, a
versioned v4 deployment policy and an actual rollback experiment remain
separate work. No old qualification or previous failed result is promoted
by these controls.
