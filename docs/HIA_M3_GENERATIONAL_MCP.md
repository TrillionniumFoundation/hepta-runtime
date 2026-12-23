# Explicit M3 generational module profiles

The administrator may select
`module-built-classic-v9-generational-object-development-v1` through
`hia_worker.selfhost_module_profile`. This is the third finite development
module profile. It emits objects through the current installed M3 compiler.
It grants no generated-object execution, adoption, rollback or slot access.

## Installation identity

Use `selfhost_compiler_manifest` for the exact
`installation-files/module-generation-manifest.json` produced by a fresh
current-source generation installation, and `selfhost_compiler_sha256` for its
exact bytes. The Hepta selector validates the original M0 baseline, M0→M3
generation observations, the separate installation observations, the complete
current source roster and the selected compiler manifest before the worker is
admitted. Copied historical observations do not restore original custody or
qualify a new source tree.

The existing worker, backend and catalog SHA fields still bind the actual
installation. M3 has no independent native helper: omit both
`selfhost_module_native_helpers_sha256` and the external
`native_helpers_manifest` / `native_helpers_sha256` fields.

The separate fourth profile is
`module-built-classic-v9-generational-native-core-object-development-v1`.
Its exact `selfhost_compiler_manifest` is the newly published
`installation-files/module-generation-core-manifest.json`; its SHA binds the
outer M3/native-Core composition. Set
`selfhost_module_native_helpers_sha256` to that composition's paired internal
helper bundle digest. External helper fields remain absent. The selector binds
the original M3 manifest and lineage, the current source, and the actual M3
linked compiler image used to build Core. A cold compiler or an M0/Core
installation cannot provide this identity. The helper ABI and the three helper
identity locations in the Worker/proof envelope remain unchanged.

The host must satisfy the existing Operator configuration, permitted immutable
manifest paths and network/cwd rules. Other producer, helper, delivery,
execution, typed-workspace and Worker-release selections remain mutually
exclusive. The retained C703 build contract rejects all current v9 module
profiles, including M3. Public tool arguments cannot select this authority.

## Qualification

The existing Hepta
`experiments/hia_compiler_modules_v9_worker/run_mcp_qualification.py` observer
has an explicit M3 branch. Invoke its unchanged exact-source, binary, manifest
and newly measured object arguments with
`--worker-profile module-built-classic-v9-generational-object-development-v1`.
Its original environment selectors and permissions remain necessary.

For the fourth profile, use the same original observer with
`--worker-profile module-built-classic-v9-generational-native-core-object-development-v1`
and the newly observed outer composition and object pins. CI uses the distinct
`generation_core` kind. It requires the complete fresh M0/M3 chain, an actual
one-call Core composition interruption with ECHILD and no publication, a new
one-call recovery, the Core admission/refusal controls, the ordinary Worker,
and this profile's real MCP result. The existing M0, Core and M3 outcome records
do not stand in for the fourth result.

The M3 observer binds the entire selected generation identity in discovery,
emission and native encoding rederivation. It uses both the original word-memory
program and the complete compiler subject, then checks controller restart and
fresh-worker replay of the exact original receipts. It retains the original
shared-object, unknown-profile, stale-profile, public administrator-field and
effect refusals, including the resource-bearing f0 export rejection.

Additional original-worker CLI controls reject an M0 manifest under M3,
an M3 manifest under M0 or native Core, a changed M3 manifest digest, and mixed
helper/execution/hosted-producer selections. These controls record their own
owned-process receipts and refusal reasons; they are not reported as MCP
successes. All existing process and context budgets remain in force.

The fourth observer also rejects M3/Core paired with an M0 or plain M3
manifest, its outer manifest paired with any of the original three profiles,
a changed composition digest, and external helper or execution selections.
The native Core observation must bind the new outer identity and the actual
M3 compiler image. Neither the original cold owner nor older MCP observations
qualify this new composition.

A source change, an offline Rust test, a local M3 installation and a real MCP
qualification are distinct observations. Publish the exact source pair and
actual runtime binary digest with each result. The emitted complete compiler
object remains unexecuted (`generated_object_invocations=0`); invoking the M3
compiler to emit it does not qualify the emitted compiler's external ABI.

## Private JSON and Core composition

The fifth explicit development profile is
`module-built-classic-v9-generational-native-json-core-object-development-v1`.
Select its freshly published
`installation-files/module-generation-json-core-manifest.json` and exact SHA
through the same `selfhost_compiler_manifest` and
`selfhost_compiler_sha256` fields. Its outer identity binds the original M3/Core
installation, two additional M3-produced JSON owners, and the current source
closure. `selfhost_module_native_helpers_sha256` remains the original internal
Core helper bundle digest. The JSON descriptor and its two owner identities
are private members of the selected composition; they add no external helper
configuration or public tool argument.

This profile sends raw `agent_program` and `agent_candidate_import` artifacts
through the selected JSON decode, canonicalization and Core admission owners.
Successful raw intake records three decode calls, one canonicalization call
and one Core admission call. Input bounds are 8 MiB of raw bytes, 262144 nodes,
128 edit levels and 64 Core levels. Owner, borrow, effects and returned-loan
semantics continue to use the existing Core contract. The selected profile
emits canonical v8/v9 objects; generated-object invocation stays at zero.

### Fifth qualification chain

The `generation_core_json` stages in
`.github/workflows/hia-current-module-core.yml` begin after the original M3/Core
ordinary Worker succeeds. They retain the original cold, M0, 175-call
generation, 16-call interrupted installation, 16-call fresh installation, and
one-call Core interruption and recovery. JSON construction then performs two
real M3 calls before a controlled interruption and two new calls in a separate
recovery directory. Each JSON construction keeps its original 20-second wall,
10-second CPU, 256-MiB address-space, 8-MiB stack and 3-second cleanup limits.
The entire CI job retains its 60-minute limit.

The new `scripts/hia_current_module_json_ci.py` consumer rechecks original
source and process records, both complete 1-MiB guarded output/workspace
regions, exact Core lineage, all seventeen published members, and the
three-owner binding. The interrupted attempt must finish cleanup with ECHILD
and leave no published installation. Recovery publishes into a fresh
directory and keeps the interrupted and recovered records separately.

The ordinary Worker emits the word-memory object and the complete compiler
object. Its actual output bytes and build receipts supply the observer's
existing object SHA and byte arguments. The Rust MCP/SSH observer selects the
fifth profile through `--worker-profile`, checks both subjects, and retains the
actual `native_json_selection` in its report. The independent fifth outcome
compares that full identity with the selected ordinary-Worker report and both
original objects. A changed descriptor, swapped owner, another profile's MCP
report, failed or skipped prerequisite, or changed source keeps the outcome
at `HOLD`.

Source controls and selected Rust tests establish their own recorded scope.
The fifth path becomes MCP-qualified only when its actual observer and every
required stage pass on the same recorded source pair. The existing four
profile outcomes remain independently required by the job, and the three
earlier outcome consumers retain their original stage definitions.

## Complete object-derived compiler selection

The sixth explicit development profile is
`complete-object-regenerated-v9-object-development-v1`.
Set `selfhost_compiler_manifest` to its fresh
`installation-files/object-compiler-manifest.json` and
`selfhost_compiler_sha256` to that manifest's exact digest.
The external helper fields and `selfhost_module_native_helpers_sha256`
remain absent. Existing compiler, delivery, execution and Typed selections
stay mutually exclusive; retained historical catalogs and C703 cannot acquire
this selection.

The Hepta selector binds the original complete compiler object emitted by
the ordinary Worker, the retained 34-call object-regeneration construction,
and the actual compiler image derived from that object. This is the complete
126-function, 1,520-block, 8,057-operation compiler subject. The separate
installation uses that object-derived compiler for two actual frontend/packer
builds and the HIA packer for the executable composition.

The parent publishes the selectable manifest only after the original outer
controller has terminated and its prepared files and native owner have been
reconciled. Original request, source, compiler, output and process identities
remain part of selection. Native and outer-controller interruption cases
retain their own failed attempts and require a separate fresh recovery.

This profile remains canonical primitive-v8/v9 object-only development.
The public object loader and resource-export refusal are unchanged.
It grants no evaluation, adoption, slot access or arbitrary object execution.
Its private complete-compiler construction does not establish all-input
compiler refinement or replace host storage, process and transport owners.

Use the separate current-source complete-object Worker qualification and the
original Rust MCP/SSH observer with this exact Worker profile. The actual
ordinary Worker, complete compiler subject, installation, replay and
interruption/recovery reports must agree on the same published source pair.
The other five profile outcomes keep their original identities and remain
independently required; a successful construction alone is not MCP or
product qualification.
