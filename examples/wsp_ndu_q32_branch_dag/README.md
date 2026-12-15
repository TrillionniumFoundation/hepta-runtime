# HIA Q32 branching DAG value kernel - source proposal v1

This new kernel computes a finite, fixed stored-coefficient Bellman DAG.
Preparation has executed **zero builds, native calls, reference cases,
checkpoints, models, solvers, training steps or old qualifications**.
The source proposal is not a build or numerical PASS receipt.

The mathematical recurrence is an un-clipped maximum over legal actions of
an instant reward plus a sum of substochastic Q32-weighted successor values.
It is independent of the older clipped single-path kernel. The proved
uniform arithmetic error is 2^-17 physical value units relative to the
same stored inputs. Law, reward quantization and model errors are separate.
The 512-state draft was superseded before execution; only this 1024-state
proposal is planned for qualification.

## Contract

| Item | Admitted range or meaning |
|---|---|
| States | 1..1024, fixed topological order |
| Action rows | 0..4096 globally, at most 16 per state |
| Edge rows | 0..8192 globally, at most 64 per action |
| Successor | Strictly greater than owning state index, below n |
| Edge coefficient | Integer 0..2^32; each action sum at most 2^32 |
| Raw terminal / instant reward | Signed integer absolute value at most 2^30 |
| Terminal | No action rows; exact terminal reward; NO_ACTION output |
| Nonterminal | At least one action and at least one legal mask equal to 1 |
| Tie | First legal flattened action row in supplied per-state order |
| Duplicate successors | Permitted; each stored term rounds independently |
| Missing row mass | Zero continuation; no implicit normalization or payout |
| Clipping | None |
| Maximum ideal raw magnitude | At most 2^40 |
| Maximum integer raw magnitude | At most 2^40+2^15, strictly below 2^41 |
| Signed partial-sum magnitude | Strictly below 2^47 |
| Uniform arithmetic error | At most 2^15 raw = 2^-17 physical |

An action-row index is not automatically a HeptaTrader action identifier.
The caller must freeze the mapping, masks, states, rewards, fees, law and
parameter/image identities. Integer argmax equality with ideal real argmax
is not claimed without a separate margin certificate. The reward bound is
1/4 physical utility unit; positive scaling and its rounding/error contract
must be explicit when a retained real-model reward exceeds this range.

## Little-endian packed ABI

All words are 8 bytes; signed rewards/values use two's complement.
The caller provides one read-only input and one disjoint mutable output.
There are no independently aliasable output arrays.

Input header (48 bytes):

| Byte offset | Type | Meaning |
|---:|---|---|
| 0 | u64 | 0x3142444e, bytes NDB1 followed by four zero bytes |
| 8 | u64 | n states |
| 16 | u64 | A action rows |
| 24 | u64 | E edge rows |
| 32, 40 | u64 | Reserved, both zero |

State table starts at 48, with 32 bytes per state:
terminal flag u64, first action row u64, action count u64, terminal reward i64.
Flags are exactly 0 or 1. A nonterminal's terminal-reward word is reserved
and must be zero. A terminal's count is zero. First-action indices are
contiguous, including zero-count terminal states.

Action table follows states, with 32 bytes per row:
legal mask u64, first edge row u64, edge count u64, instant reward i64.
Legal masks are exactly 0 or 1. Edge ranges are contiguous over all rows.
All masked rows are fully validated; they are omitted only from the max.

Edge table follows actions, with 16 bytes per row:
successor index u64, coefficient raw word u64.

Exact input extent is 48+32*n+32*A+16*E, at most 294960 bytes. No padding or
unassigned rows are allowed. An all-terminal graph may have A=E=0.

Output header is n,A,E (three u64 words). Each state then has an i64 value
and a u64 chosen action row. Terminal choice is 0xffffffff. Exact output
extent is 24+16*n, at most 16408 bytes. Success returns that extent as the
Core u32 result; Core validation errors are the constants in contract.py.
The foreign wrapper packs ABI errors above the low 32 bits: extent=1<<32,
null=2<<32, address=3<<32, overlap=4<<32. No wrapper error enters Core.

The complete validation pass precedes the first write. Every rejection
checks unchanged full output sentinel and read-only input in qualification.
The supported guarantee excludes asynchronous termination after validation,
invalid native pointers, concurrent external input mutation and hardware
failure. Read/write allocation provenance remains the caller's obligation.

## Source and independent oracle

q32_branch_dag.pseudo retains signed_less and q32_product from the frozen
old path source, while all graph validation, accumulation and max control
are new. build.py checks the retained functions' exact ASTs before authoring.
The frozen WSP18 helper imports only load/put from finite_binary64.hepta;
its dependency closure and namespace inverse AST are checked. No binary64
floating-point operation is called by this kernel.

reference.py uses exact Fraction arithmetic and a floor/remainder
nearest-even rule, without limb decomposition or unsigned wrap. It evaluates
both the mathematical rounded DP and the ideal stored-input DP. Native
output bytes must equal the independent rounded oracle exactly. Every
state's exact error must satisfy the new bound. The fixed matrix includes
a case where integer and ideal actions correctly differ.

MATH_NOTES.md proves value bounds, product correctness, overflow exclusion,
error propagation, validation order and the limits of outer-planner use.

## Frozen dependencies

Runtime source basis:
TrillionniumFoundation/hepta-runtime at
e94b8e00735fcb4f6f73b70bd9e6f954c1dbf30d.

Compiler:
TrillionniumFoundation/Hepta at
4eb5d1242f49745f5bceb2134e2db5f189952478.

contract.py and SOURCE_PROTOCOL.json bind all source, compiler anchor and
support SHA256 values. The known foreign wrapper has a 1 MiB ceiling;
the chosen 294960-byte export extent is within it. This is direct x86-64
Linux HIA compilation. There is no interpreter or LLVM fallback claim.

## Planned finite qualification and budgets

The fixed public matrix has 33 valid native cases, 43 invalid native cases,
2 allocated-range alias cases and 10 host refusals before loading the image:
at most 78 native call intents and 66 independent reference-DP evaluations.
Thirty valid cases are small DAGs; two depth-1024 chains and one packet at
all three global maxima are explicit structural-limit fixtures. No random
seed, adaptive cases, historical input arrays or parameter selection is used.

Exact output transcripts, input bytes, case names and call ledgers are
retained. Calls and reference evaluations have fsynced intent records.
An exception reports attempted, returned and completed-operation counts
separately. Unknown operator status never authorizes a retry.

Build: one build_program_machine API call, one shared image artifact,
zero object artifacts and zero kernel calls; 1 CPU, 1 GiB address-space
limit, 120-second CPU and cooperative acceptance deadline; external
operator wall timeout 180 seconds.

Qualification: one run, 1 CPU, 256 MiB, 30-second CPU and cooperative
acceptance deadline; external operator wall timeout 60 seconds. These
cooperative checks do not interrupt a stuck ctypes call. The external
operator must enforce its own timeout; durable ledgers retain conservative
cost upper bounds on interruption.

Compiler internals may re-emit an in-memory image for their own identity
reverification. The budget counts one build API invocation and one shared
artifact, not an unsupported claim that every internal emitter runs once.

## Required next gates

1. Root reviews and publishes all source, protocol and dependency pins.
2. Only an explicit build GO permits the single build call into a fresh,
   create-only task-owned directory.
3. Root reads BUILD_BINDING.json and independently binds its SHA and image.
4. A separate qualification GO permits the one fixed synthetic matrix.
5. Failure and partial output remain evidence. No source changes, retries,
   extra cases or real-model application follow automatically.

This proposal does not install weights, improve a checkpoint, implement
general nonlinear NDU, prove a shared-law optimal policy, or complete the
end-to-end weight-edit acceptance controller. It supplies a small,
bounded arithmetic component with separately stated assumptions.
