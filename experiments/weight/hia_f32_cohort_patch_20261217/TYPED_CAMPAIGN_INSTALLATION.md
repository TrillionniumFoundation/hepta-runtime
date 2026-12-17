# Typed HIA installation in the original Campaign adapter

The existing adapter can opt into the qualified HIA byte-edit owner through
one additional typed `owner.hia_patch` installation. This is a research source
change; it adds no public MCP registration and supplies no promotion authority.
The model owner remains Rust, the episode and Campaign orchestration remain
Python, and the parameter-copy and statistical arithmetic kernels are HIA.
This is not an all-HIA subsystem or a floating-point optimizer.

The original owner installation fields remain `binary`, `binary_sha256`,
`config`, and `config_sha256`. Without the optional installation, the command
continues to contain exactly the owner binary and config path. With it, the
only additional accepted fields are:

```json
{
  "hia_patch": {
    "schema": "hepta.weight.hia-f32-owner-installation.v1",
    "profile": "/absolute/canonical/private/f32_patch_batch.profile.json",
    "profile_sha256": "EXACT_PROFILE_SHA256",
    "artifact": "/absolute/canonical/private/f32_patch_batch.so",
    "artifact_sha256": "EXACT_ELF_SHA256"
  }
}
```

Both SHA placeholders must be replaced by actual lowercase 64-digit digests.
The fixed command contains the owner, config, HIA profile, profile SHA, and
HIA artifact in that order. Neither installation level accepts arbitrary argv,
an alternate executable, a callback, or an unpinned module.

The adapter verifies the outer frozen profile against disk and its retained
in-memory value, then checks owner/config identity. For HIA it additionally
checks canonical paths, all nested fields and types, the exact profile schema
and ABI, fixed resource caps, finite ordered F32 bound words, profile SHA,
ELF SHA, and the profile-to-ELF binding. The same checks run after an owner call.
A failed post-call check follows the existing unknown-outcome path and retains
the original request for reconciliation. The Rust loader remains responsible
for private installation ownership/mode, the sealed immutable ELF snapshot,
and actual native invocation.

## Ledger and compatibility boundaries

No second alpha ledger is added. The original `Campaign` creates and reserves
the slot, fixes the candidate and episode tape, runs the existing native gate,
and returns its original receipt. On the normally completed rejection path,
the original cohort owner performs reverse edits and the adapter verifies the
complete restored bytes. Arbitrary exceptions, transport loss or process
termination still require the same request and original installed identities;
they do not guarantee immediate rollback or prove non-commit.

The old two-argument installation schema remains accepted for new Campaign
invocations using this source. That does not make existing v4 plans and slots
transparently upgradeable: the Python adapter itself participates in their
frozen evaluation closure. Existing v4 Campaign records must retain their
original Python closure, owner binary, and profile. The original native
journals likewise retain their original binary identity.

## Fixed qualification

The new source and execution budget were frozen before any new owner or gate
call. The single planned chain uses six synthetic F32 parameters, one fixed
negative candidate, one original Campaign slot, the predeclared tape 0..127,
128 paired complete episodes, one actual native statistical gate invocation,
and original-owner restoration. The provider and gate reference are unchanged.
The candidate is expected to be rejected; statistical admission remains false.
There are no Hepta Neuron, market, fresh scientific holdout, or optimizer calls.

Seven installation refusals cover unexpected argv at both levels, wrong owner,
profile and ELF pins, cross-kernel binding, and in-memory profile alteration.
The separate ten-case function-level metadata regression also checks unchanged
legacy argv and on-disk profile mutation. It uses an explicitly non-executable
owner fixture and invokes no owner, native kernel or Campaign slot. It does not
stand in for the actual native chain, which needs its own execution receipt.

The source artifact is
`Hepta_HIA_F32_Typed_Campaign_Source_Frozen_v1_20261217.zip`, SHA256
`df7a3b06265730f49e93e05f68361f600f9f0109e327267cdba9ba782a78fedd`.
Its source-freeze SHA is
`4163a3902dc4020e68cd7776b72143e813b0a3d3275a88e9e65d54da76b270ce`.
The independent review and all actual execution records must be read alongside
this specification. Full configured dev-server release gates are separate.
