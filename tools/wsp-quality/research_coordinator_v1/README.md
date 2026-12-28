# Stored-patch research coordinator v1

This component exposes one callable Python CLI over the already qualified Laya
F32 HIA parameter kernel and the unchanged host durable transaction layer. The pair-binding backend is an
explicit adaptation for this engineering fixture; the native ELF, native loader
and host RecoveryStore retain their qualified bytes.
It is a research-copy interface. It has no production installation, transaction,
deployment, model acceptance, or registered MCP operation.

## What the planner actually does

The planner compares one observed current adapter with one explicitly constructed engineering target. It records their
exact model identities, one changed F32 word, expected old words, replacement
words, tensor permissions, source dependencies, native ELF identity, expected
call count, and the current workspace generation. It is a stored-difference
planner, not an autonomous semantic optimizer or circuit discovery method.

The preimage is the observed current six-tensor Laya adapter. The target flips
only the lowest fraction bit of payload word 66, in model.scorer.1.A at coordinate
[0, 0]. Its sign and exponent are unchanged and both values are finite. The target
is a new engineering fixture, not the earlier historical-scorer diagnostic or a
scientifically evaluated candidate. The historical parent and original diagnostic
were not locally readable while the remote h service was stalled; missing bytes
were not reconstructed. That unexecuted initial CLI draft is retained privately.

| Artifact | Bytes | SHA-256 |
| --- | ---: | --- |
| Current adapter / trial preimage | 9,988 | 94a8a2275e92fa6343b5c2b662c3a440c3cc870f067d73e86bb1c0069b880ee0 |
| Explicit one-word engineering target | 9,988 | 2c8fe319f7e16c7848374eea6a8cbb073ecb0d9729daa2c9efdea6a82e781a3b |
| Existing HIA ELF | 17,832 | e0e6afb399f107f13763927d25551f23ce00ac95b059a0788565f6293bcbf96c |

The inspector reads the actual safetensors header, validates F32 shapes, offsets,
payload coverage and finite-word counts, and reports a role mapping based on
tensor names and the fixed layout contract. It does not infer activation
semantics. Planning and applying support only the pinned pair above.

The 472-byte header and first 264 payload bytes (66 ACT words) are protected.
Only the four scorer tensors may differ. The target changes one byte; all
2,379 payload words are validated by the existing native transaction contract.

## Callable interface

Python 3 on Linux x86-64 is required. Keep the five pinned runtime source files
and DEPENDENCIES.json together. Supply the three private input files under
their exact names from hia_backend.INPUT_PINS. The ELF is loaded from a sealed
memfd after its full hash is checked.

The discovery command exposes the versioned interface and scope:

~~~sh
python3 coordinator.py describe
python3 coordinator.py inspect --model /absolute/fixed-inputs/CURRENT_CANDIDATE.safetensors
~~~

Create a new, private research workspace, then obtain an immutable stored plan:

~~~sh
python3 coordinator.py init-research --workspace /absolute/new-research-copy --inputs /absolute/fixed-inputs --ack-research-copy
python3 coordinator.py plan-stored-patch --workspace /absolute/new-research-copy
~~~

The plan command prints its exact plan_path. Use that returned path in
apply-isolated:

~~~sh
python3 coordinator.py apply-isolated --workspace /absolute/new-research-copy --plan /absolute/new-research-copy/plans/PLAN_ID.private.json
python3 coordinator.py verify --workspace /absolute/new-research-copy
python3 coordinator.py recover --workspace /absolute/new-research-copy
~~~

An optional --quality FILE stores the supplied JSON evidence and classifies it.
This version does not implement a verifier for external model-quality proofs.
Missing evidence, a negative external statement, and an asserted positive
statement all remain unproved and require rollback. Byte-edit success never
authorizes model acceptance.

Every command emits one JSON response. Exit 0 means the requested interface
operation completed; it never means the model passed quality. Exit 3 is an
explicit precondition rejection such as WrongModel or StaleGeneration.
Unexpected operational errors return exit 1 and may leave a pending generation
for a later recover operation. The saved error response and stderr remain
separate from any completed native receipts.

## State, native execution and durability

CURRENT.safetensors is the fixed research preimage. Each valid apply reserves a
new generation and creates a unique trials/trial-GENERATION-PLAN directory.
Only that trial's ACTIVE.safetensors is temporarily published. The coordinator
holds an outer cooperating-writer lock; the unchanged RecoveryStore owns the
trial lock, immutable snapshots, journal, file replacement, fsync and readback.

The validated plan supplies the full expected and replacement payloads.
HIA performs the actual in-memory forward edit. The host publishes that exact
candidate into the isolated trial. With quality still unproved, the same HIA
kernel performs the inverse edit; the host publishes the returned exact
preimage and verifies the complete 9,988-byte file. A completed generation is
consumed even though its trial rolled back. Reusing its older plan is rejected.

The plan schema is hepta.wsp.stored-f32-patch-plan.v1. Generation numbers are
canonical decimal u64 strings, not lossy JavaScript numbers. A plan is accepted
only when it exactly equals a newly reconstructed manifest for the bound pair,
source dependencies, permissions, workspace identity and generation. Its
changed-word application must reconstruct the full pinned engineering artifact.

Recovery never invents missing observations. A crash may happen after native
execution but before its receipt is written; saved receipts for interrupted
trials are therefore lower bounds on calls. The complete successful integration
cycle has two actual receipts. Recovery of a pending journal uses the unchanged
host snapshot layer; it is not a pure HIA file transaction.

## Qualification and scope

The source protocol, complete input bytes and the new target identity were saved
to Library before execution. The actual Linux x86-64 run passed all three new
integration scenarios through 11 CLI process invocations.

| Scenario | New native parameter calls | Observed outcome |
| --- | ---: | --- |
| Valid plan, quality evidence missing | 2 | Actual HIA forward and inverse; all 9,988 parent bytes restored |
| Replayed older generation | 0 | StaleGeneration before reservation; state, trial count and current copy unchanged |
| Wrong bound model | 0 | WrongModel before reservation; supplied negative-case bytes and state unchanged |

The actual kernel is the pinned 17,832-byte ELF above. The run made no native
quality-gate calls, model forward calls, world evaluations or GPU calls.
Whole qualifier-plus-waited-CLI CPU was **1.639101 seconds**; wall time was
**1.828659679 seconds**. These are engineering integration costs, not an
end-to-end NDU cost. A saved-evidence author review used no native calls and
confirmed both native receipts, all three case outcomes, the immutable snapshots,
the exact plan word and the complete restored file. It is not an independent
review or a new universal machine proof.

The exact private PROTOCOL.json was fixed before execution. The public
PROTOCOL.public.json is its parameter-value-free projection; SOURCE_FREEZE.public.json
binds the original source and protocol bytes. qualify_coordinator.py records every
CLI argv, stdout, stderr, exit code and response. Native forward and inverse
receipts, plans, quality decisions, snapshots, journals, events and both research
workspaces are preserved in the private package. COMPLETE_PROCESS_COST.public.json
covers the entire new qualifier process and its waited CLI children; per-command
and body timings are subsets, not additional costs.

Only the new interface lifecycle is qualified here. The previous 7,379 kernel
cases and seven durable cases are not rerun. The new coordinator's additional
crash windows are not newly fault-injected; the inherited host fault-recovery
evidence remains a separate component. The recover command is exercised here
as an idempotent completed-cycle no-op.

The original adapter acquisition, prior HIA build and old qualification costs
belong to their existing ledgers. Constructing this one-word engineering fixture
is separate host preparation; it is not a model or world evaluation. This
component has no new model forward, world sampling, statistical quality gate,
GPU work or deployment. Agent inference, network/provider service, source
preparation, artifact transfer and archive work are not measured by its
qualifier CPU ledger.

The earlier local evidence loss and four unresolved original raw-evidence
gaps remain documented in the F32 recovery package. This integration uses the
new recovered-and-qualified F32 ELF; it does not reconstruct lost observations
or turn old aggregate summaries into complete raw evidence.

## Limits

The supported environment is an owned Linux research directory with
cooperating writers. Hashes bind observed bytes and dependencies; they are
not a defense against a hostile owner who replaces the entire coordinator.
Native buffer liveness, correctly sized views and absence of concurrent
mutation remain caller assumptions. Finite qualification does not establish
all-input ISA correctness or arbitrary power-loss durability.

An agent can discover and invoke a consistent stored-patch workflow through
this CLI. Choosing scientifically useful weights, evaluating an actual Laya
model, proving population quality, integrating a registered HeptaRuntime
service tool and production installation remain separate tasks.


## Reproducing the recorded engineering cycle

The complete private evidence archive includes the three exact input files,
the original frozen protocol, all source files and every observed receipt.
Extract it into a private directory. Keep the recorded qualification untouched
and give a rerun a new, empty output parent directory:

~~~sh
mkdir -m 700 /absolute/new-engineering-run
python3 /absolute/extracted/research_coordinator_engineering_v1/run_with_cost.py --source /absolute/extracted/research_coordinator_engineering_v1 --inputs /absolute/extracted/research_coordinator_engineering_v1/inputs --output /absolute/new-engineering-run/qualification_v1
~~~

A rerun creates new workspace identifiers, journals, cost measurements and
plan hashes. It cannot substitute for any lost original observation. The
public package contains callable source and parameter-free summaries; it
does not publish private tensor words or binaries.
