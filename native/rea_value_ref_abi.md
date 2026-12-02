# Private retained Value reference capability

Status: the separately emitted capability and its real lifecycle gate are qualified. Two actual NativeBuild constructions produced the identical 1437-byte image ef62b42417d982a93708b6469e824a3c7174059c158629c956f51766a680f3cb. The lifecycle gate passed 41 controls, 32 real OS threads and three independent actual final-release failure cases, with full source custody and 1429-frame independent readback. This interface is independent of the fresh Evidence owner. Public Session/default/whole Runtime remain unqualified; no pointers, native handles or tokens are exposed in public JSON.

## Ownership and lifetime

One actual ready HREAVH01 Value enters this capability after the real owned flow has completed its edit and committed. Creation transfers that Value only on a nonnegative context return. Failure leaves the caller's original custody unchanged.

A successful reference owns one count. retain creates one further count without copying the Value, its arena, strings, or finish image. Each successful retain must have one release. Every borrower holds its own count throughout all synchronous readonly callee calls. Passing the same single count concurrently to retain and release is outside the private contract.

The arena becomes immutable by contract at this boundary. Only readonly admitted producer/measure/order modules may receive its borrow. No edit, mutable finish step, parent ownership operation, or general verifier that uses the arena as mutable workspace may run on a shared reference. General verification/import must finish while the actual Value is still exclusively owned. Runtime keeps all images and the immutable real value_destroy entry alive until all references and sticky cleanup failures have been resolved.

The first session insertion owns a retained reference. A response has its own reference. Later insertion of a semantically equal record preserves the existing stored record and first origin/order while the current response may hold the new record and its current origin, matching the original Arc behavior. Session policy decides equality, origin, cancellation checks, and atomic publication; this mechanical capability does not inspect JSON or evidence IDs.

## Native ABI

All functions use Linux x86-64 System V. Contexts and entries are private, verified capabilities supplied by Runtime. Caller output memory is real, admitted, writable, and disjoint from the reference context, actual Value handle and entire retained arena. Callers serialize context mutation other than concurrent retain/release of independently owned references.

| Entry | Arguments | Return |
| --- | --- | --- |
| create | rdi=actual ready Value; rsi=actual immutable value_destroy entry | nonnegative reference pointer; negative errno leaves original Value with caller |
| retain | rdi=reference | 0 adds one reference; negative errno leaves count unchanged |
| borrow | rdi=reference; rsi=output; rdx=capacity>=64 | 64 and exact HREVBR01; negative errno writes no partial borrow |
| release | rdi=one owned reference | 0 consumes it; last success also destroys actual Value and frees reference mapping |
| state | rdi=live reference or sticky-error custody; rsi=output; rdx=capacity>=64 | 64 and HRAVRS01, for private diagnostics/cleanup |

create requires the actual handle magic/self/PID/extent, state=1, emitted total=0, edit lease=0, finish image present, valid arena pointer/capacity, and actual valid root/used/sequence. The stored HREVBR01 snapshot is compared with the live handle whenever borrow succeeds. Borrow never transfers the mutable Value handle.

retain uses an atomic checked increment. Zero, a non-live state, and UINT64_MAX are refused without wrap. release uses an atomic checked decrement; exactly the transition from one to zero runs actual value_destroy once. A release caller must already own a count.

If final value_destroy or munmap fails, the reference is a sticky cleanup-error context, still holding the actual custody that failed to release. The negative result is not successful teardown. The caller places that context in Runtime's existing cleanup quarantine; it must not drop the pointer, fabricate a successful destruction, reset the count, retry through another owner, or publish it as a live retained Value. Runtime shutdown remains incomplete while such custody exists.

## HREVBR01 borrowed view

The 64-byte output is the same private view shape used by the existing real edit capability, but it grants readonly use only:

| Offset | u64 field |
| --- | --- |
| 0 | ASCII HREVBR01 |
| 8 | version 1 |
| 16 | actual immutable arena pointer |
| 24 | actual arena capacity |
| 32 | actual root offset |
| 40 | actual used extent |
| 48 | actual Value sequence |
| 56 | actual retained finish image entry; lifetime only, not permission for mutable calls |

Offset 48 is the retained finish sequence from actual HREAVH01+56, matching the ready finish scratch sequence at arena+1032. It is not the decoder field at arena+8 and is not the reference count. The real initial take and edit commit obtain it from the actual finish receipt.

No borrower caches the view beyond its held reference's lifetime. No offset or pointer from public JSON may replace a field.

## Reference context

The actual native mapping is 4096 bytes. These offsets are frozen by the actual emitter and lifecycle gate; default registration remains separate:

| Offset | Field |
| --- | --- |
| 0 | ASCII HRAVRF01 |
| 8 | owning process PID |
| 16 | actual self address |
| 24 | extent 4096 |
| 32 | actual HREAVH01 handle, cleared only after successful real destroy |
| 40 | actual immutable value_destroy entry |
| 48 | atomic reference count |
| 56 | state: 0 live; 1 final cleanup in progress; 2 sticky cleanup failure |
| 64 | exact cleanup error, initially zero |
| 128 | frozen 64-byte HREVBR01 snapshot |

HRAVRS01 state output: magic at 0, version=1 at 8, count at 16, state at 24, error at 32, has_actual_custody at 40, root at 48, used at 56.

## Session seam

Session HIA policy uses opaque private record IDs, not native pointer arithmetic. The mechanical session table maps those admitted IDs to held ValueRef capabilities. retain/release are the only count operations. The same Runtime-global table is shared across sessions/requests; no connection creates an independent registry to bypass existing lock, cancellation, or shutdown rules.

The completed lifecycle gate used actual parent-acquired and flow-committed Values, including a RawValue worker root, actual last-drop destruction, independent-reference concurrent release, readonly output non-alias checks, actual creation ENOMEM and three actual munmap failure points. In the 32-thread case the count reached 65 and returned to 1 before the last release. The independent processes preserved sticky custody when arena, handle or reference unmapping failed; process exit is not reported as successful Runtime teardown.

Current-response versus first-stored-body/origin and atomic Session publication remain the independent Session policy/integration task. The ValueRef result does not qualify the public Session/default path.
