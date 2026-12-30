# First-exit mass constraints for direct weight edits

`weight_guarded_linear_patch` now accepts `first_passage_mass` alongside its
existing constraints. This connects the three-channel first-hit representation
already used by Hepta Neuron to the Runtime's fixed-row edit evaluator.

```json
{
  "kind": "first_passage_mass",
  "call": 0,
  "put": 1,
  "survival": 2,
  "tolerance": 0.000001
}
```

The three columns must refer to the same initial condition and horizon, with
the following mutually exclusive events:

| Column | Event |
| --- | --- |
| `call` | The upper boundary is the first boundary reached by the horizon. |
| `put` | The lower boundary is the first boundary reached by the horizon. |
| `survival` | Neither boundary has been reached by the horizon. |

For these events, `call + put + survival = 1`. When a process may still survive,
the existing two-channel `complement` check is the wrong invariant. It would
reject a valid partition such as `(0.25, 0.125, 0.625)` and could encourage
renormalization that removes real surviving mass.

This is also distinct from two **ever-hit** probabilities in a process that
continues or resets: upper-hit and lower-hit events can overlap. Those require
their own joint-event representation. Neither `complement` nor this three-event
constraint should be applied to overlapping events. The new constraint checks
declared output semantics; it does not infer events from tensor names.

## Validation and recovery

All column indices must be distinct and within the actual head output width.
Tolerance must be finite with `0 <= tolerance < 1`. Each probability must be
finite and lie in `[0,1]`; a negative subnormal or a value just above one is
invalid even when the declared tolerance is large. Signed zeros are admitted.
The tolerance applies only to the mass sum, not to the individual probability
bounds. Values are never clipped or renormalized.

The numeric operation order is

```
exits = call + put
total = exits + survival
abs(total - 1) <= tolerance
```

Each operation is ordinary rounded binary64 arithmetic. In the existing Runtime
guard, the rows originate from its F32 linear forward. This is an engineering
consistency check, not an outward-rounded bound on the exact real sum.

Malformed constraints fail before any candidate artifact is published. A
well-formed candidate that violates conservation is rejected even if its primary
MSE or action-value score improves. It follows the existing inverse-artifact
path: publish the exact reverse patch and check the original full-file hash and
predictions. The source checkpoint and active model pointer are never overwritten.
Recovery failure is reported as unverified; it cannot become acceptance.

The numerical helper is in `src/mcp/weight_first_passage.rs`. Its source digest
is included in the guard journal's named source fingerprint, in addition to the
already-bound guard, forward and artifact sources. Consequently a changed helper
cannot reuse acceptance retained for different source bytes.

## Existing journal entries across a source upgrade

The journal already derives each `wgj1_` identity from its canonical request,
declared roots and named implementation sources. Changing the guard or adding
this helper changes that identity, including for an otherwise identical request.
The source upgrade therefore does **not** mean an old entry has been recovered.

Old intents, candidate manifests and completion records remain at their original
identities. This change does not delete, migrate, rename or overwrite them. A
new-version request creates or reconciles its own identity and must not be
presented as the completion of a previous-version interrupted request. Preserve
the original executable, sources, request and state configuration when an old
entry remains unresolved, and reconcile that entry with its original version
before treating an upgrade as operationally complete. This patch supplies no
automatic cross-version migration or recovery mechanism.

The existing journal tests continue to check exact same-request retries,
interrupted recovery, changed checkpoint/candidate bytes, changed completion
metrics and explicit recovery failures. Native mass-kernel qualification is a
separate result and cannot substitute for these owner and artifact tests.

## HIA implementation and measured scope

`hia/native/weight_first_passage_mass.hepta` contains the same check as an HIA
scalar entrypoint with four `u64` arguments. Each argument is the exact IEEE
binary64 bit pattern, rather than a numerical integer conversion. Return values
are 1 for a passing partition, 0 for a probability or conservation violation,
and 2 for an invalid tolerance. This fixed-width ABI admits every bit pattern
and rejects nonfinite values before arithmetic.

The HIA function implements its rounded additions and subtraction using the
existing integer-based `finite_binary64.hepta` helpers. It introduces no C or
Rust arithmetic import. The qualification script verifies that the four reused
helper bodies remain byte-equivalent after symbol renaming.

The direct HIA backend emitted an x86-64 ELF shared object and executed it on
60,250 deterministic boundary and random cases. Its results matched the Python
F64 reference and the actual Rust helper compiled with Rust 1.95.0. The cases
include surviving and absorbed endpoints, negative tiny numbers, nonfinite
encodings, mass loss and duplication, signed zero, exact tolerance boundaries,
and adjacent representable values. Five focused Rust helper tests also passed.

See [the reproducible component qualification](../../experiments/weight/first_passage_mass_20261229/README.md).
The compiled component is not yet selected by the public native HIA MCP tool
route. The current public guard implementation remains Rust. Python assembles,
links and tests the HIA artifact; it is not the arithmetic implementation.
This check does not implement first-passage dynamics, a latent-state reset,
causal localization, a full model graph, NDU optimization or checkpoint quality
improvement. Those properties require their own model and task evidence.
