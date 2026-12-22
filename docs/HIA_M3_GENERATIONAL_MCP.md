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

The [independent M3 native Core job](HIA_M3_NATIVE_CORE_MCP.md) supplements the
existing four-profile workflow with its own fresh original custody. Both use
the shared original-source and process-request consumer, and preserve all
existing product entry points and their fixed budgets.
