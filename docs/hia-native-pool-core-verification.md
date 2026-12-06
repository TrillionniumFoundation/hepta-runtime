# Pool Core verification: private native composition

The completed recovery qualification uses Runtime 59f3c4988941f2aadac5df055d89855f9c20efb6, tree c5c16fce2955605d22d2e5b215cb818c3e61277e. It composes the actual installed Profile, PrivateRoot, SSH agent protocol and retained validation workers. Publication in a later tree does not extend this qualification to public pool dispatch, complete initialization, masters, queues, the full Tokio scheduler or all installed configuration consumers.

## Original behavior retained

The authority is the complete src/mcp/runtime/ssh_observation_pool.rs, 57,578 bytes, SHA256 6449eacab5a3a1c74fa9ba52b665e9b5a91ac32b2692cd1f215e928321bde14a. The original Rust oracle retains complete Profile and PrivateRoot implementations and all four Core verification methods. Only unrelated Core fields are removed, with a complete inverse, and a private activity-count getter is appended to the original validation module. Complete activity, Completion and ticket implementations remain original Rust inputs. The fixed complete Tokio select source is also bound.

Core.verify_files preserves this sequence:

1. A real retained worker performs a complete checked Profile file read, using the original ticket checkpoints.
2. The awaited owner ticket keeps the same activity lease alive. The owner checks its lifetime TID and performs a second complete checked file read.
3. The owner verifies Profile boundaries and checks stop/deadline before acceptance. The original ticket finish path retires the lease.

A metadata-only check after await is insufficient: the second complete read must detect same-length changes that retain metadata.

verify_profile_for performs verify_files, actual Root verification, the actual SSH agent exchange, comparison with the current OnceLock, and another complete verify_files. OnceLock is observed after agent completion. The HIA has a separate action for that original observation point, including concurrent publication while the agent is pending.

| Complete check result | Request scope | Lifecycle scope |
| --- | --- | --- |
| Success | Return success | Return success |
| Typed AgentLookupDeadline | Return error without the scope's explicit freeze | Return error and freeze |
| Any other error, mismatch or cancellation | Return error and freeze | Return error and freeze |

An ordinary errno 110 is not the typed exception. A retained worker's independent Completion rules still apply; the Request exception cannot suppress a freeze independently required by a late worker.

## Policy and mechanical transport

The new policy is authoring/public_process_v1/pool_core_verification.pseudo. Its normal author generates staged/public_process_pool_core_verification_v1.hepta and its composition JSON. Normal full 6056 compiler admission produced:

| Item | Bytes | SHA256 |
| --- | ---: | --- |
| Core HIA source | 91,661 | ae9d7c335b4353f6e1b0776d605f05c6d3d59c0419f181d3caee585186636a79 |
| Core image | 127,743 | fb1f35716ae4d4b6d9c85a7f5bad7f78eebede58f2540413262626093f3e6194 |
| Unchanged original validation image | 115,933 | d671dc32a7fb4aa5da8036ea54b01741c99d83b05a5030820cbb75fc3840735e |

The native validation C/header are an exact whole-source inverse projection of retained pool_validation_carrier.c and .h. Only the mechanical threading, synchronization, allocation and transport layer changes. The original validation HIA, pseudo, author and oracle remain required inputs.

C executes closed HIA actions. It does not replace verification policy with a snapshot or manufacture agent success. Actual compiler and transitive headers are bound; two normal compilations are compared byte for byte. The generated assembly is preserved, and the final fixture links the freestanding units into one .text image without libc or TLS. Generated assembly is a build result: source changes require a new normal construction.

PrivateRoot remains unchanged. A separate whole-TU projection appends a read-only private identity getter, then normal compilation and section collection retain only that getter. It confirms that Core's Root belongs to the identical Profile and statx anchor. The complete retained Root TU is required to reproduce this projection.

## Private ABI and ownership

The complete pool_core_verification_native_bridge.h is authoritative. Constructor arguments are:

| Position | Borrowed capability |
| --- | --- |
| 1 | Images: Core, validation, then the six actual agent images |
| 2 | Actual admitted Profile |
| 3 | Actual PrivateRoot created from that Profile |
| 4 | The same process statx anchor |
| 5 | The real atomic u64 cancellation cell, only 0 or 1 |
| 6 | Once-initialized, nonresetting validation serial |
| 7 | Private scheduler select capability |
| 8 | Output pointer receiving the owned Core only on success |

Borrowed objects outlive Core, all requests and all workers. Core does not free them. Failed construction does not consume them. No public JSON, arbitrary pointer or profile snapshot creates these capabilities.

The Profile query capability must serialize enter, query, full copy of borrowed output, and leave with every user of the same installed engine. The fixture supplies a shared lease for its Core owner and workers and rejects older fixture selectors while Core exists. This is a fixture restriction, not proof that public preflight, finish and every other configuration consumer are coordinated. That full-process integration remains external.

| Request operation | Original behavior |
| --- | --- |
| 0 | Exclusive initialize identity prefix: unchecked files, Root, actual agent lookup with now+5s, then OnceLock binding |
| 1 | verify_files |
| 2 | verify_request_profile / Request |
| 3 | verify_profile / Lifecycle |

Operation 0 is only the original identity prefix. Effective SSH and subsequent full initialization remain outer-owner work. Operations 1–3 take the original absolute monotonic u128 deadline as low/high u64 words. Agent uses min(request deadline, now+2s); poll, resume or worker scheduling never refreshes a request budget.

start_native allocates an unpolled request. poll_native begins work. The API exposes borrowed result, drop, request free, snapshot and wake FD. Every boundary checks the complete u64 return. Resource or ABI faults stay separate from semantic Rust success/error.

A terminal HPCVR001 frame is eight u64 words followed by diagnostic bytes:

| Offset | Field |
| --- | --- |
| 0 | HPCVR001 |
| 8 | Operation |
| 16 | Kind: 0 success, 1 ordinary error, 2 typed AgentLookupDeadline |
| 24 | Explicit freeze requested |
| 32 | Diagnostic byte length |
| 40 | Final HIA sequence |
| 48 and 56 | Zero reserved fields |
| 64 | Complete diagnostic bytes |

Full extent is 64 plus diagnostic length. Success has no diagnostic. Result replay does not consume it. The gate compares complete original formatted error chains and the typed deadline distinction; arbitrary anyhow object reconstruction is not claimed. Only the proven random owned Root path is normalized.

## Retained workers, drop and scheduler observations

Real raw-clone workers and futex synchronization preserve the original concurrency model, including the 512-worker bound. This is not a total-request limit. Each worker thread record remains at a stable address from clone through join. The kernel CHILD_CLEARTID address is never moved, copied or freed early. Join uses the kernel-compatible non-private futex wait and unmaps the stack only after observing TID zero. Condition waits keep the original absolute monotonic deadline across EINTR.

Caller drop does not pretend a retained worker has completed. Real Completion and ActivityTicket stay alive until it returns. Late errors, freeze and retirement remain original validation HIA decisions. An agent-only pending future has no worker ticket; dropping it alone does not freeze. Failed submission retires the actual caller ticket before clearing ownership bookkeeping.

Core free rejects outstanding requests, workers and returned owner tickets. Successful destruction additionally requires an externally quiescent owner: no concurrent new, start, request-free or destruction. The atomic request count is a busy observation, not an Arc last-reference protocol. Raw callbacks must not call libc/TLS/Python or unwind. Original Rust unwind tests have reference-only qualification.

The private scheduler capability provides two complete-u64 methods:

- poll_budget: 0 actual cooperative Pending, 1 eligible. Both original selects call it first on every poll.
- start_branch: 0 agent first, 1 stop first. Only the eligible non-biased agent select calls it. Retained biased select does not draw a branch.

Budget Pending does not poll a child, observe stop, or select a branch. A later poll repeats the original ordering. Both simultaneous-ready outcome domains and both private branch observations are tested. This is not qualification of Tokio's full RNG stream or cooperative scheduler. Public requests cannot invent a branch or a budget suspension.

## Completed construction and behavior domains

A new normal exact source checkout rebuilt the ordinary 332-logical/164-physical graph with 158 fresh members. Normal construction then produced 148 original fixture members, 175 actual Profile members, 177 Root members and 180 Core members. Every step preserves all previous member bytes and uses an explicit whole-source inverse for changed predecessor identities. Core table indices are [177,178,179,152,154,155,156,157].

The final fixture is 58,650,624 bytes, SHA256 41137316d15dd7d3725933347f2f3b692ff15f63c3e8757ebab7d782cb8a93fd.

| Completed gate | Actual count | Meaning |
| --- | --- | --- |
| Complete Core recovery behavior | 76 cases, 848 records | 231 explicit canonical original/native pairs, independently checked with exact JSON types |
| Lifecycle and scheduler recovery controls | 27 cases, 1,131 records | 58 explicit canonical pairs; remaining records include snapshots, frames and control observations |
| Unchanged original reference tests | 26 tests | Original Rust only; not native foreign-unwind qualification |

Main report: 40,327,748 bytes, SHA256 56c0682ea59e0a80819d2815bfbc04fadfc123195e62c437a26bd9dd51a31602.
Lifecycle report: 35,415,300 bytes, SHA256 7ba8f5cb850e952897bf35f7605bba2a34e3a59f23eb00ca48eef0151837877e.
Original 26-test report: 4,467,171 bytes, SHA256 6c8c6b42d2a5dbc3f9ca289f0917cc8e064de91e15ab250b38d4c88f964df729.
All three actual jobs succeeded with exit 0, durable terminal output.

The complete original methods and the 60-second exchange / 30-second cleanup budgets remain. The lifecycle gate includes retained caller drop, late error, stop/expiry, eight held callers plus an independent ninth, agent-only drop/stop, mutation before the second read, late OnceLock, cooperative Pending, and both ready branches. Drain polling makes record count variable: this run has 1,131, not an invented replacement of an earlier run's 1,134.

The observer only controls its direct owned children under the same UID. Twenty-four records hold at initial clone stop. Two records each hold eight workers at a real profile-file openat entry. All 16 entries include the kernel GET_SYSCALL_INFO bytes, op 1, x86_64 arch, 80 returned bytes, syscall 257 and actual pathname. No entry/exit-toggle guess is used. All observers release/detach; deadlines, registers, text and syscall return values are not changed.

The full main archive has 24,760 regular files, 24,294 bound by the original report. Lifecycle has 15,219 regular files, 15,056 so bound. Every archived regular byte and every comparison JSON was read locally. External compiler/sysroot contents are not all copied into these archives; their complete source identities and terminal rechecks belong to the construction and qualification reports.

## Historical loss is not repaired by a new PASS

Earlier ROG directories disappeared. They were not rebuilt at their old paths. An earlier 500 ms case reached different real stages: original returned typed agent deadline, while native rejected validation before authority acceptance. Complete durable stdout/stderr preserve that failure; its report and five detailed JSON files remain missing. Known hashes remain loss records, not recovered bytes.

The new typed-deadline inputs use ordinary 8-second total requests and a real peer blocked 3 seconds, crossing the unchanged original 2-second lookup cap. These are separate inputs. They do not make the old 500 ms outcomes equal. The new gate retains its complete old qualifier/inverse, loss proof, complete actual logs and exact same-byte agent-source rebinding. Old physical metadata continuity is not claimed.

All of these remain false: historical counterexample bytes recovered; old gate recovered; old qualification relabelled; wall-clock stage equivalence; all public query consumers serialized; full Tokio scheduler; public pool; whole Runtime; cloud CI; native foreign unwind; arbitrary anyhow object reconstruction.

## Source layout and reproduction

Normal builders are build_pool_core_images.py, build_pool_core_original.py, build_pool_core_installed_fixture.py and qualify_pool_core_original_tests.py. Arguments explicitly identify exact runtime, full compiler/cold evidence, source bundle, support and fresh outputs. Missing or unknown precursors are rejected.

pool_core_recovery retains the actual recovery controllers, complete original/derived qualifiers, proofs and loss data. SOURCE_BUNDLE_V4.json is the exact 21-file input to the executed image builder. Fixed host paths and report hashes in the actual controllers describe the completed domain. A future run must bind its own complete new reports through explicit inverses; it must not edit old evidence, recreate a lost location or reuse a PASS label.

prepare_pool_core_source_layout.py only copies exact published bytes into a new owned directory. This new repository layout has not executed the gates. Publication metadata separates current native inputs, independent original-test inputs, normal construction inputs and publication data/documentation. Retained repository files remain byte-identical. No default builder, public dispatcher/tool list or public pool route is changed by this component.
