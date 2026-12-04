# Executable WSP route without a Mac parser-cap exception

## Current route

The existing Mac controller remains the durable process owner. An AI agent uses
the already authorized `process_start` route with a configured Linux host, an
explicit executable and arguments, a fixed idempotency key, and finite timeout.
The controller's existing host policy continues to authorize that request.
There is no automatic SSH-target discovery or dynamic executable selection from
checkpoint content.

On Linux, a new private task directory contains a fixed Runtime binary, a source
manifest, an explicit operation manifest, synthetic or separately admitted
checkpoint inputs, and a minimal standalone policy. The runner checks the whole
binary SHA256 before execution, the complete source-input set and hashes before
and after, and the exact checkpoint identity. It starts this Runtime's stdio
MCP server with that policy. It does not import the live controller configuration
or token. The independently demonstrated full-service shadow uses no resident
worker profile, shell tool, provider connection or production model activation.

The Linux Runtime owns descriptor admission, bounded parser subprocess startup,
model tensor resolution, immutable artifact/cohort publication, guard journal
locking, exact request replay and whole-byte inverse restoration. The Mac
controller owns dispatch identity, durable process outcome and retained output.
The agent validates the JSON-RPC/receipt chain and refuses to promote a failed
or unverified result. Loss of a tool response is reconciled with the same
idempotency identity; a fresh request is not used to hide an unknown outcome.

This is a composition of existing qualified paths, not a new Mac weight-worker
profile. `weight_config.rs` still rejects nonempty worker profiles on a
non-Linux controller, and the worker-record owner retains separate Linux-only
publication rules. The route must not be described as enabling those profiles.

## Required bindings for each real operation

| Boundary | Required identity or observation |
| --- | --- |
| Dispatch | Configured host, explicit executable/argv, exact operation key, finite budget and authoritative job status |
| Runtime implementation | Whole executable digest and exact source/input manifest; compiler/features recorded |
| Checkpoint | Complete file digest plus descriptor identity before/after; no inferred identity from a filename |
| Edit program | Tensor map, ordered expected/replacement words, protected bytes, objective/data bindings and update budget |
| Evaluation | Actual candidate forward on the declared rows and arithmetic profile; missing or failed evaluation remains unverified |
| Publication | Immutable artifact receipt and exact candidate bytes; no claim that a live model pointer changed |
| Rejection/recovery | Original bytes restored and rehashed; failed or interrupted requests retain the owner-specific journal outcome |
| Mac orchestration | Durable result readback and pinned receipt verification, without substituting a success summary for source/binary binding |

The prior Linux full-service shadow demonstrates the eight native tools through
22 checks. The separate actual-owner regression demonstrates SIGKILL recovery,
cancelled-RPC lock lifetime and retained-byte corruption cases. These are
different evidence layers; a graceful stdio restart is not a crash experiment.
Likewise the new Mac 15-check result is not an eight-tool editing-loop pass.

Task efficacy remains separate. A tiny synthetic checkpoint validates transport
and invariants, not improved Hepta Neuron reward, preservation of prior skills,
generalization, trading return or mathematical equivalence to a live checkpoint.
Actual model experiments must separately bind representation, state law, feature
precision, dataset split, objective and candidate weights.

## A native Darwin parser would need a new explicit profile

The existing absolute 768 MiB address-space contract cannot be established in
the observed Darwin process, even for the tiny C probe. A native implementation
must therefore be designed and qualified under an honestly different memory
contract before it can replace the Linux route.

A plausible bounded native profile would separate untrusted parsing into a
minimal subprocess and account for all controllable dynamic allocations,
metadata expansion, buffers, recursion, thread stacks and output. A bounded
arena or allocator alone is insufficient if dependencies can allocate outside
it, create mappings directly, or retain uncharged allocations. The profile must
bound those paths or reject them, include native allocation/serialization
overheads, and demonstrate adversarial header and count cases. CPU, output,
descriptor and wall-clock limits must remain enforced. Parent cancellation and
unexpected parent death need explicit qualification; Linux PDEATHSIG/seccomp
behavior must not be claimed on Darwin.

Polling resident memory is not a hard pre-allocation limit. Setting
`RLIMIT_DATA` or RSS without proving coverage is not equivalent to AS.
Adding observed baseline virtual space to the old cap changes the contract and
does not prove a bound on all future mappings or physical consumption. Neither
is used in this candidate.

This native parser profile remains open. It does not block use of the current
Linux-owned editing loop. The full installed-version bridge also remains open:
37 source files and authenticated historical launcher provenance are missing.
No controller replacement or launch authorization migration is included here.
