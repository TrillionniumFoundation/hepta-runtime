# Coordinator evidence verifier v2 — read-only linkage check

This standalone CLI strengthens verification of saved trials from the fixed
engineering coordinator v1. It does not change the v1 writer, its dependency
manifest, its source freeze, the old workspaces, or their execution receipts.
The original normal-cycle evidence remains valid.

## Why this is separate

The v1 verify command checked native receipt identity and full-artifact outputs,
but did not read both binding files or connect every transaction, invocation and
saved-reference field. Independently reviewed original evidence did contain the
correct links. This version validates those links explicitly.

There is no implicit migration. The verifier contains a fixed allowlist for the
original 644-byte DEPENDENCIES.json, SHA-256
40c7ec24a25637b225d35f392b8e43fa7104f20d87e64b256271ac43029a9cb9,
and the exact five source files that it names. The original coordinator source
remains 25,304 bytes, SHA-256
51f948b4db9031d815d55fa1c9f4b705bd60a81a40bf8c112993b26786cb528b.
A different source or dependency identity is unsupported, even if a JSON file
claims that it passed.

## Invocation

~~~sh
python3 verify_evidence_v2.py --workspace /absolute/existing-v1-workspace --v1-source /absolute/original-v1-source
~~~

The command opens existing writer locks read-only and takes shared flock locks.
It does not create a lock, load a native library, import the old writer modules,
execute a model, create a trial, restore a file or write any evidence. JSON is
written only to stdout. The caller may redirect that output to a new file.

Exit 0 means all recorded trial rows have complete supported saved bindings.
Exit 4 reports incomplete evidence or a workspace without a completed trial.
Exit 3 rejects inconsistent or unsupported evidence. None of these outcomes
proves model quality.

## Completed-cycle links checked

- Workspace identity, generation, source dependencies and exact stored plan
  bind COORDINATOR_BINDING to the fixed parent, target and ELF.
- The complete plan is reconstructed from the fixed v1 contract, and the
  workspace and trial copies must contain identical original bytes.
- HIA_BINDING binds the original forward receipt, adapter invocation, journal
  transaction, ELF and both immutable snapshots.
- The forward receipt has a null transaction ID because it precedes journal
  creation. The inverse receipt belongs to the journal transaction. Both
  receipts have the binding's adapter invocation ID.
- Input/output artifact identities and expected/replacement payload identities
  are checked in their actual forward and inverse directions. Six recorded
  argument words and their three extent values are checked.
- Quality classification is recomputed from the actual optional QUALITY_INPUT,
  including the absence case. It remains unproved.
- CLI_RESULT must reference the actual final journal and both complete native
  receipt files, with exact byte sizes and hashes.
- All six events must agree, including provided_exact_parent with
  active_changed=true followed by already_parent with active_changed=false.
- Parent and candidate snapshot bytes and read-only modes, and the complete
  final active preimage, are checked.

Incomplete, recovered or abandoned trials do not have to contain binding or
receipt files that were never written. They receive an explicit incomplete
verdict and a saved-receipt lower bound. Missing observations are not invented.

## Actual validation

The saved original completed workspace passed the new CLI without another
native call. Ten malformed-link controls and two incomplete-evidence controls
were checked in memory. All 13 checks passed. The old workspace bytes, file
modes and mtimes, and all original writer/dependency bytes, remained unchanged.

The complete qualification process and its waited read-only verifier child used
0.253695 CPU seconds and 0.319111251 wall seconds. New native calls and model
calls were zero. The metadata controls are not runtime fault injections and do
not replace the earlier durable failure-recovery qualification.

The public package contains the verifier, qualifier, freeze, result and cost
summary. The private package retains exact command output, malformed test
documents and the old evidence identities. Existing private input artifacts
remain required to reproduce the full check.

## Proof and trust limits

This is an integrity and ownership-linkage check on saved artifacts under a
fixed writer-source trust profile. It is not a native reexecution, an all-input
machine/hardware proof, a model-quality proof, or proof against a hostile owner
who fabricates a mutually consistent evidence set. A source hash identifies
code; it does not itself prove that a historical execution occurred.

The new coordinator pending-generation crash windows have not been newly
fault-injected. The unchanged host's prior recovery qualification is separate.
The v1 scientific and quality scope remains unchanged.
