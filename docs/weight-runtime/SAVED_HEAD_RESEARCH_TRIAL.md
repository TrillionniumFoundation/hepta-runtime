# Saved-H native head research trial

Status: isolated implementation, awaiting bounded build/MCP qualification. This
document does not authorize an additional native call or compilation.

## Existing owners and the remaining connection

The base is `hepta-runtime@53b85527dff67fabe40b1130df604ffb693ccca6`.
`weight_cohort_patch` already creates a complete immutable checkpoint with an exact
global update budget and inverse edits. `weight_cohort_restore` publishes a new
artifact whose complete bytes equal that checkpoint's parent. Their retained
transaction, owner fence, storage quota and request journal remain the effect
owner. The new entry must not create another model publisher or alter an online
incumbent.

`weight_linear_forward` performs Rust F32 arithmetic and is a different contract.
`weight_cohort_reachability` executes HIA on caller-supplied graph actions and does
not prove a parameter-to-action binding. Neither is a substitute for the qualified
HIA sequential F64 head and first-legal argmax pair.

HIA `generation`/`epoch` identifies a compiled program slot and its leases. It is
not a model version. Here a **model generation** is the existing immutable cohort
tuple `(artifact_id, request_id, complete_checkpoint_sha256)`. Every requested
parent tuple is checked against its retained cohort manifest and complete bytes.
This is parent-lineage checking; it does not assert that a research artifact is the
current production model or introduce an unimplemented mutable-slot CAS.

## Two-stage computation

For each frozen Q head, compute exact F32-value norms and differences:

```
D[a] = sum_j abs(Qcandidate[a,j] - Qparent[a,j])
E[a] = D[a] + 100 / (2^53 - 100) * (L1(parent[a]) + L1(candidate[a]))
```

All operations deciding stability are integer/rational comparisons. The existing
direct `num-bigint` dependency is sufficient; no new library or float tolerance is
needed. Each input coordinate satisfies `abs(H[j]) <= 1`, the stored bias column
is literal positive one, and the previously qualified H/F32 grid excludes
underflow. Even an unchanged editable Q row retains its old/new rounding terms.
Copied Q0/Q4/Q5 have error zero.

Let `j` be the saved BP4 first legal maximum. For every legal competitor `a`, its
exact saved gap must be `> E[j]+E[a]` when `a<j`, and `>= E[j]+E[a]` otherwise.
Only then is the row certified stable and its original action reused. Signed zero
is equal, so legitimate later-action ties are preserved. This is a sufficient
condition; an unresolved row is not a failed candidate.

Unresolved rows alone are packed into the already qualified head ABI, with new
Q147 words from the complete candidate checkpoint, original H and original
terminal/mask words. The existing head ELF produces the exact bytes consumed by
the existing argmax ELF. Calls are made in batches of at most 2,048 rows. Stable
and computed actions are scattered back into the original order, yielding one
complete candidate strategy. No old state is run through an Actor, dot oracle,
optimizer or Bellman DP.

Saved D/T original Actor actions can be compared to that strategy as a separate
diagnostic. Equality is a per-dataset result; differences remain explicit and do
not change the frozen stability threshold. Full Actor equivalence and quality
admission remain false regardless of that comparison.

## Input and installation binding

Requests choose existing cohort IDs and frozen source identities. They cannot
choose an ELF, symbol, compiler, backend, interpreter or host. An opt-in research
installation supplies the qualified head and argmax paths and an exact profile
hash. The existing private, owned, no-follow loader and sealed-memfd checks are
reused. Both ELF hashes are fixed to the qualified artifacts:

| Kernel | SHA256 |
| --- | --- |
| Sequential head | `a91b8a073120cb9f650c7bde48736e57bb7149586bd3ad3b68a88c9f4191c76d` |
| First-legal argmax | `d101fb3671fbdf609d25273d485c649a41e88a01b97887c79644e1fb83d4bd24` |

The saved-data installation is independently bound to the actual prior
qualification result, its complete frozen-input manifest, per-world results and
private cache member hashes. A caller-provided `passed` flag is never sufficient.
The selected old checkpoint must equal the prior qualified BP4 complete SHA; each
cache H/q/action/mask/terminal commitment must equal its retained manifest entry.
The candidate must keep body and B words exactly equal to that parent.

H and terminal provenance remain explicit: this tool reuses previously qualified
saved bytes and checks their identity. It does not claim to recompute the original
tanh, Belief, First-Passage, Reset or terminal path. General arbitrary supplied H
requires a separate qualification and cannot use this saved-BP4 certificate.

The transcript binds the original master and world index, parent and candidate
full checkpoints, H source and raw bytes, terminal source and raw bytes, masks,
original/expected action hashes, native kernel/profile identities, source code,
and immutable cohort generation. Changing any of these under the original request
key must conflict with its retained request, not allocate another attempt.

## Patch, verification and restore

The narrow edit surface is the existing Q147: `w2` rows 0..2 and `b2` entries 0..2
of the frozen `[48,85] -> [4,48]` model. Tensor parsing uses the current native
descriptor parser; complete checkpoint SHA validation remains in the owner.

The orchestration sequence is:

1. Check configured installation, complete parent generation, saved-data
   qualification, fixed edit mask, exact budgets and request identity.
2. Take a candidate already published by the existing cohort owner. Require its
   source path to be exactly the retained parent artifact and its original source
   hash to equal the parent's complete checkpoint. The caller can create a BP4
   parent anchor using the owner's existing exact no-op artifact operation; this
   consumer does not introduce another publisher. Bind the candidate's immutable
   generation and the complete research input/gate digest in the original request
   journal.
3. Before any native call, retain a started marker in the existing cohort request
   journal. Hold its request lock and the original owner fence through completion.
4. Derive the complete candidate policy using exact stable rows plus native
   unresolved rows, then compare the predeclared action contract.
5. On a checked failure, invoke the existing inverse owner using a deterministic
   restore request identity. Verify the restored complete SHA equals the original
   parent and return the restored immutable generation. A restore error is an
   explicit incomplete recovery, never a success.

The original parent artifact is never overwritten. The journal retains success,
failure, native call counts and recovery identity. A repeated identical completed
request returns its original receipt. A started request without a terminal receipt
after interruption must restore through the original inverse identity rather than
rerun unknown native work. A live retained task owns its lock even when its RPC is
dropped. A process-wide crash cannot promise a completed restore at the moment of
crash; the preserved parent and durable inverse enable same-identity recovery.

All production adoption fields stay false. No HIA language v9 default, existing
compiler schema, production slot or running HeptaTrader model is changed.

## Current consumer bound and verification budget

The standalone eight-call paired replay is complete: D reused 71,110 stable rows
and executed 323 native rows; T reused 65,463 stable rows and executed 5,970 native
rows. Both complete 71,433-action policies matched their saved original Actor
policies. It does not need to be repeated for this consumer implementation.

The first MCP entry is `weight_cohort_saved_head_trial`. It accepts immutable
parent/candidate tuples, the configured profile SHA, the exact prior qualified
input SHA, a predeclared full policy SHA, and a native budget of zero or two. It
intentionally admits only one head/argmax pair and at most 2,048 unresolved rows;
more unresolved rows fail before native execution and use the original inverse
owner. D fits this bound. The earlier standalone T result does not enlarge this
first consumer's runtime contract.

The optional runtime configuration is `weight_saved_head_hia`, containing
`native` (profile path/hash and the two fixed ELF paths) and `qualification_root`
(the complete preserved BP4 phase2 run). Absent configuration remains omitted
from serialization and disables this research entry. Callers cannot select these
paths. The existing cohort patch installation still selects the original reverse
backend; this consumer never changes it.

Source/byte preparation and formatting are separate from compilation. The pending
qualification uses the existing desktop Rust target and registry cache, one
offline locked main build and one filtered five-case arithmetic test invocation.
An isolated real MCP session will verify generation/input drift refusal, complete
policy equality, original-key completed replay, zero-native-budget rejection and
full inverse restoration. Exact session and resource bounds must be frozen before
the first build or consumer native call. The old complete integer dot oracle,
141 FP controls, 233 argmax calls and 322 full phase2 calls are not repeated.

The implementation digest explicitly covers six listed source files. Complete
build/dependency closure is a separate build qualification; the digest is not
advertised as a substitute. The 120-second RPC cutoff does not terminate admitted
native work: the original retained owner and fence continue, and only the same
request may reconcile. A physical process crash requires subsequent same-identity
recovery. Neither a passed behavior hash nor a selected research generation grants
planning, model quality or production admission.
