# HIA Agent-native tools in hepta-runtime

The optional `hia_worker` configuration registers eleven HIA tools in the actual
Rust MCP router. The worker emits x86-64 machine code and ELF objects through
an administrator-selected HIA producer. The default is Hepta's direct backend;
an explicitly pinned standalone selfhost compiler supports a bounded canonical
object path, an explicitly selected scalar shared proof profile, and a separate
administrator-selected pure-u8 execution profile. Finite hosted ARM64 object
profiles retain their independent supplied-object proof selection and execution refusals.
The Agent selects program changes and, for the direct producer,
explicit machine plans. The adapter runs no profitability optimizer and offers
no implicit compiler or assembler fallback.

The tool family is disabled unless an administrator configures a pinned worker.
The source contract is `src/mcp/hia_tool_catalog.json`. `tools/list` preserves its
input and output schemas, including nullable references and conditional claims.
Both requests and complete worker reports are checked against that contract.

## Installation and authority

Install the Hepta direct-backend/tool-service candidate on an already configured
Linux execution host. The Python environment must include the dependencies of
that Hepta candidate. With that installation as the current directory, obtain
its actual pins:

```sh
python3 -B -E -s -m hepta.hia_agent_worker --installation-manifest
```

Merge the `hia_worker` object from `config/hia-worker.example.json` into the
existing runtime configuration and replace its host, paths and pins. Its host
must already exist in `hosts`; caller arguments cannot supply an SSH destination,
interpreter, source root, store root or environment. The installation and artifact
capture roots must fit that host's read policy. The private state root requires
read/write authorization and must be disjoint from the source installation.

The worker pin is SHA-256 of canonical compact UTF-8 JSON mapping installed
relative paths to the SHA-256 of their actual bytes. The selected Hepta version's
`hepta.hia_agent_contract.installation_manifest` is the authority for this
inventory. It includes the production `hepta/**/*.py` modules, the complete
`DISCOVERY_FILES` collection, and the explicitly enumerated native-source and
build-resource collections. Packaged `hepta/_data` assets are included through
those resource collections, not mistaken for Python modules. The inventory is
therefore larger than the tool catalog and two introductory language documents;
do not reconstruct its pin from that older subset or from a Git commit ID.

The backend and catalog have separate identities. The adapter passes all three
expected pins on fixed argv; the worker checks them before creating writable
service state and reports actual installed hashes. Native helpers, when selected,
have the additional bundle identity described below. These pins bind the listed
source and resource bytes. They do not attest the Python executable, OS, linker,
system libraries or hardware firmware.

The state root belongs to the configured operator authority and persists across
its sessions. It is not per-ChatGPT-user isolation. HTTP credentials and native
session admission remain the existing runtime's responsibility. Returned artifact
digests and context references do not create execution permission.

Start the existing server normally:

```sh
hepta-runtime mcp --runtime-config /path/to/reviewed-runtime.json
```

The usual authenticated streamable HTTP transport also exposes the same router.
No separate HIA scheduler, HTTP server or command endpoint is introduced.


## Explicit native helper installation

A configured Python worker may execute an administrator-selected bundle of HIA
native helpers. The runtime profile accepts the paired fields
`native_helpers_manifest` and `native_helpers_sha256`. The manifest path must be
absolute, fit the host read policy, and remain outside the mutable worker state
root. The digest is lowercase SHA-256 of the exact bundle bytes. Both fields are
omitted when no bundle is selected; absent fields do not introduce JSON nulls or
change an otherwise identical legacy profile identity.

The bundle has exactly these top-level fields:

| Field | Required value |
| --- | --- |
| `schema` | `hepta.hia.native-helpers.v1` |
| `target` | `linux-x86_64-lp64` |
| `abi` | `hia-byte-six-argument-v1` |
| `helpers` | Entries with `selector`, `manifest_path`, and `manifest_sha256` |

Each selector must be in the installed worker's explicit allowlist. Each entry
pins the exact existing helper manifest, whose source, image and ABI are checked
before entering the service. An entry path may be absolute or relative to the
bundle parent, without parent traversal. Installed bundle, manifest and image
files must satisfy the worker's ownership, mode and single-link checks.

Obtain the installation identities with the same explicit selection that the
runtime will use:

```sh
python3 -B -E -s -m hepta.hia_agent_worker \
  --installation-manifest \
  --native-helpers-manifest /srv/hepta-install/native-helpers.json \
  --expected-native-helpers-sha256 ACTUAL_LOWERCASE_BUNDLE_SHA256
```

Keep the returned worker, backend and catalog pins, and add the same manifest
path and returned `native_helpers_sha256` to the `hia_worker` object. The adapter
passes the selection through fixed argv; a tool caller cannot select a helper,
override its pin, or add a `HEPTA_HIA_*` environment variable. Changing this
selection changes the full profile and request body. A mutation retains its
original tool/key owner identity and therefore conflicts with a changed body.

A terminal worker report must include exactly the selected optional helper
digest. Scoped checker receipts bind the same installation, including that
digest when present. The separate required `checker.native_selection_sha256`
identifies the checker's actual native selection and is not the bundle digest.
Neither digest alone establishes machine-code execution or universal compiler
correctness.

The worker's JSON protocol, request journal, persistence and Python adapter
remain hosted. The first integration selection exercises the
`HEPTA_HIA_AGENT_IDENTITY_MANIFEST` scalar guard and real emitted workload images;
it does not claim that the entire worker has become native.

## Explicit selfhost object producer

The optional paired `hia_worker` fields `selfhost_compiler_manifest` and
`selfhost_compiler_sha256` select the standalone selfhost compiler instead of
the default direct producer. This selection is separate from the native helper
bundle: enabling a scalar helper does not select a standalone compiler.
`config/hia-worker-selfhost.example.json` illustrates the additional fields.
Omitting both fields keeps the direct producer and omits them from serialized
profile JSON; an otherwise identical profile retains its identity.

The path must be absolute, permitted by the configured host's read policy,
outside protected roots and outside the mutable worker state. The lowercase
digest is SHA-256 of the exact original bytes of the
`hepta.hia.program-selfhost-compiler.v1` manifest, not a hash of a reserialized
document or of the compiler ELF. That manifest separately pins its executable,
source, cold qualification and provenance. The installed worker validates those
producer requirements; a well-formed configuration pin alone is not qualification.

Query installation identities with exactly the selection used by the runtime:

```sh
python3 -B -E -s -m hepta.hia_agent_worker \
  --installation-manifest \
  --selfhost-compiler-manifest /srv/hepta-install/selfhost-compiler.json \
  --selfhost-compiler-sha256 ACTUAL_LOWERCASE_MANIFEST_SHA256
```

Copy the returned worker, backend and catalog identities into the profile.
`worker_sha256` still identifies the installed source inventory;
`backend_sha256` also binds the selected producer description, including the
manifest, executable and source provenance. The runtime includes the path and
manifest digest in the complete profile and request hashes, and passes both on
fixed argv. Tool arguments cannot choose a compiler, switch producers or supply
these installation fields. A changed selection under an existing mutation key
conflicts with its original owner rather than starting a replacement job.

Without an additional delivery selection, this selfhost path admits primitive v8 scalar Core with
`codegen.kind: "canonical"` and `output_kind: "object"` only. A completed result
must report `codegen_backend: "hia-selfhost"` and `linker_used: false`; the runtime
checks that the reported producer matches the configured one. Shared output,
Agent plans, evaluation and adoption are not part of this selfhost slice.
Unsupported requests retain a diagnostic instead of a direct-producer fallback.
The Python worker, JSON protocol, journal and persistence remain hosted.

Object production does not extend the MCP verifier's independent Safe Core
machine-proof range. That existing entry remains the advertised v1 shared-image
profile; a selfhost object or a build receipt does not become an independent
machine proof merely because emission completed.

## Explicit selfhost scalar shared proof profile

An administrator may additionally set
`hia_worker.selfhost_delivery_profile: "selfhost-scalar-shared-v1"`, as shown in
`config/hia-worker-selfhost-shared.example.json`. This value requires both
compiler-manifest fields above. Unknown values and unpaired selections are
rejected. Omitting this field preserves the preceding object-only selection and
does not add a null or a new key to otherwise identical profile JSON.

Obtain installation pins with the full selection:

```sh
python3 -B -E -s -m hepta.hia_agent_worker \
  --installation-manifest \
  --selfhost-compiler-manifest /srv/hepta-install/selfhost-compiler.json \
  --selfhost-compiler-sha256 ACTUAL_LOWERCASE_MANIFEST_SHA256 \
  --selfhost-delivery-profile selfhost-scalar-shared-v1
```

The runtime passes the same delivery on fixed argv. It is included in the
serialized administrator profile and request identities; the selected producer
description also changes `backend_sha256`. The same manifest in object and
shared configurations therefore has different backend/profile identities.
Tool callers cannot select this option or replace the existing request body
under a reused mutation key.

This profile admits one primitive-v8 function, one pure u8 argument/result and
one straight-line block containing at most 64 supported operations. Its
discovery document lists the exact constant, wrapping-arithmetic and bitwise
scope. It emits the actual pinned compiler's object, links a closed zero-import
x86-64 ELF with GNU ld, and requires fresh independent supplied-byte validation
before a completed shared result is published. A completed result must identify
`codegen_backend: "hia-selfhost"`, `selfhost_delivery_profile` with the exact
selected value, and `linker_used: true`. The runtime rejects output-kind,
canonical-codegen, producer or delivery-marker mismatches. It also retains
the mainline guard binding `independent_selfhost_scalar_shared_validation`
to the selected shared delivery; a proved native refinement cannot replace
that method with same-producer re-emission or another machine-proof profile.

The `hepta.hia.agent.build.v3` receipt retains two distinct artifacts: the raw
compiler object and the final shared ELF. Its original producer receipt binds
compiler stdout and the object hash. A separate linked receipt binds the final
ELF, complete internal body/wrapper layout, source identities and five original
SMT query artifacts. Linking does not rewrite the compiler's object receipt.

The Agent can then request `hia_verify` with `claims: ["lowering_refinement"]`
and the exact native artifact, build receipt and backend profile. That request
runs a new validation of the supplied Core/object/final bytes, without producer
re-emission. Its method is
`independent_selfhost_scalar_shared_validation`; its artifact profile is
`hia.safe-core.pure-u8-selfhost-scalar.supplied-elf.x86_64.v1`. The five obligations
cover a non-vacuous caller contract, modeled memory bounds, SysV saved state and
stack preservation, modeled termination, and complete-RAX equivalence for all
admitted inputs, including arbitrary high input bits. The checker/model, solver,
loader, hardware and caller assumptions remain explicit. Unknown, refuted,
incomplete or late results do not become proofs.

`encoding_check` is still a separate comparison with re-emission by the same
producer. Neither that comparison nor the independent refinement receipt grants
execution authority or proves universal language/checker soundness. This
MCP delivery profile alone rejects evaluation and adoption; a completed emission never
claims that its generated shared program ran or that loaded bytes were observed.
The default direct backend and object-only producer retain their own advertised
verification and execution scopes.

## Explicit selfhost scalar shared execution

The administrator may additionally set
`hia_worker.selfhost_execution_profile: "selfhost-scalar-shared-execution-v1"`.
The closed value requires both selfhost compiler pins and
`selfhost_delivery_profile: "selfhost-scalar-shared-v1"`. It conflicts with
hosted ARM64 selection. Omitting it preserves the exact previous configuration
serialization and the delivery-only refusal of evaluation and adoption.

Query installation identities with precisely the configuration that will run:

```text
python3 -B -E -s -m hepta.hia_agent_worker \
  --installation-manifest \
  --selfhost-compiler-manifest /srv/hepta-install/selfhost-compiler.json \
  --selfhost-compiler-sha256 ACTUAL_LOWERCASE_MANIFEST_SHA256 \
  --selfhost-delivery-profile selfhost-scalar-shared-v1 \
  --selfhost-execution-profile selfhost-scalar-shared-execution-v1
```

Copy the returned worker, backend and catalog pins into this administrator
profile. The fixed argv, complete profile hash and request digest bind the
selection. Callers cannot set an execution profile, a compiler or a target.
A mutation still belongs to its original tool plus request key; changing the
administrator configuration does not create a new owner for an uncertain call.

The producer's discovery must state the execution profile and advertise
evaluation/adoption support. Completed `hia_evaluate` and `hia_adopt` results
must carry the exact selected `selfhost_execution_profile`; the runtime rejects
missing, mismatched or unselected markers. Emission still reports
`native_execution_observed: false`. Its retained build and immutable execution
subject bind the producer, Core, original object, final image and public ABI.

The finite route remains one pure primitive-v8 u8 argument/result. Each actual
load requires a fresh supplied-byte proof in its owned child, sealed final-image
bytes and complete live executable-byte binding before and after calls.
Full RAX and explicit high-word input probes are observations under that
declared ABI; they do not prove all platform, solver or checker assumptions.
Retained receipts never authorize skipping the next load's proof.

A test adoption uses only its own newly created disposable slot and state.
It still requires the retained evaluation, exact generation/epoch and the
frozen acceptance criteria. Same-key replay observes the original result;
an unknown effect is observed under its original job identity. This adapter
does not deploy a worker or change a production slot automatically.

Unmeasured model/discovery costs remain unknown, and
`require_net_benefit=true` retains the incomplete-cost refusal. A finite
qualification may explicitly allow an unchanged artifact-size result and
disable that net-benefit requirement; such a run measures the declared control
path rather than establishing an optimization benefit. The original native,
context, request and cleanup budgets continue to apply.

The audited hosted workflow selects this execution profile in a separate
`--selfhost-scalar-shared-execution` scene. Its real Rust stdio and SSH route
freezes a 256-case wrapping-u8 workload, retains both original objects and
shared images, and checks the original fresh child proofs and complete RAX
observations. The scene uses its own disposable slot for conditional adoption,
rollback and three held/following-lease calls, then checks same-key replay
without a second owner job or effect. Every proof query and before/after live
executable-byte observation remains an original artifact. Reading that evidence
does not re-run the solver or generated image. The delivery-only and ARM
refusals remain separate original scenarios. These declarations describe the
gate; only the exact source pair's original terminal results qualify a run.

## Explicit hosted ARM64 object profiles

The administrator-only `hia_worker.hosted_scalar_object_profile` selects one
finite hosted object producer. `config/hia-worker-arm64-object.example.json`
shows the macOS selection; the Android value uses the same Linux worker and
transport. The object target is separate from the worker's operating system.

| Administrator profile | Object target | Format |
| --- | --- | --- |
| `hepta.hia.program.macos-arm64-scalar-object-hosted.v1` | `arm64-apple-macos13` | `MACHO64` |
| `hepta.hia.program.android-arm64-scalar-object-hosted.v1` | `aarch64-linux-android` | `ELF64` |

Unknown values are rejected. This field cannot be combined with native-helper
or selfhost-compiler fields, including a selfhost delivery selection. Omitting
it preserves the previous default and omits the field from serialized profile
JSON. Obtain installation identities with the exact intended selection:

```sh
python3 -B -E -s -m hepta.hia_agent_worker \
  --installation-manifest \
  --hosted-scalar-object-profile hepta.hia.program.macos-arm64-scalar-object-hosted.v1
```

Copy all three returned source/backend/catalog pins into the worker profile.
The runtime passes the selection on fixed argv and includes it in the profile
and request hashes. `backend_sha256` binds the selected target's producer
description and installed source inventory. A tool caller cannot choose or
override the target, supply an executable, or replace an existing operation
with a new producer under the same mutation key.

Discovery supplies the primitive-v8 example, target profile, object format,
closed scalar domain and a Core-admission-only objective. The supported domain
has one function and one block, up to six unsigned `u8`/`u32`/`u64` parameters,
one result, and at most 64 constant or wrapping add/subtract/multiply
operations. `hia_emit` accepts canonical object output. Completed results must
carry the exact selected `hosted_scalar_object_profile`, `target_triple` and
`object_format`. With no separate native-owner selection, they report
`codegen_backend: "hia-direct"` and keep linker,
external-assembler, native-execution and adoption flags false. These fields are
absent from a completed result when this selection is absent.

With no separate native-owner selection, the worker's hosted Python emitter
produces the target object; no LLVM,
external assembler, linker, target execution or remote device deployment is
part of this route. The build receipt binds the admitted Core, actual object
hash and length, target, source snapshot, symbol inventory and producer pins.
Those bindings do not constitute an independent machine-code proof.

With no separate proof selection, `hia_verify` accepts only a Core subject and
`core_admission` claims in this profile. An unsupported subject or any encoding, equivalence or lowering claim
rejects the whole request without a proof result. Evaluation, adoption and
rollback are unavailable. Runtime independently refuses a completed response
that claims those operations or widens the selected scope. Existing bounded
device-execution evidence for the public platform APIs is separate from
qualification of this MCP route.

## Explicit supplied ARM64 object semantics

An administrator can additionally select
`hia_worker.hosted_scalar_object_proof_profile` with the single admitted value
`hepta.hia.arm64-scalar-supplied-object-semantics.v1`. This requires one of the
two hosted ARM64 object profiles above. Native-helper and selfhost selections
remain incompatible. Omitting the new field preserves the original Core-only
configuration and serialized profile bytes. Tool arguments cannot enable it.

Query installation identities with both exact selections, for example:

```sh
python3 -B -E -s -m hepta.hia_agent_worker \
  --installation-manifest \
  --hosted-scalar-object-profile hepta.hia.program.macos-arm64-scalar-object-hosted.v1 \
  --hosted-scalar-object-proof-profile hepta.hia.arm64-scalar-supplied-object-semantics.v1
```

Use the returned worker, backend and catalog pins together with those same
administrator fields. Runtime binds the additional selection to fixed argv,
the complete profile and request digests, and the durable owner's request
identity. Mutation keys retain their original meaning: a changed selection
under an existing key cannot silently start a replacement job.

Emission remains canonical object production without target execution. The
proof selection does not turn an emission receipt into a semantic proof.
After emission, request exactly `claims: ["lowering_refinement"]` with a
`native_artifact` subject containing that object's reference, its original
`build_receipt`, and the selected backend profile. Core admission remains a
separate request for a Core subject. Completed emission and verification results
retain the selected proof-profile marker and exact target/format; verification
also binds the original candidate, context and supplied artifact references.

The independent check uses `arm64-scalar-supplied-object-smt-v1` and identifies
`hepta.hia_arm64_object_validation._validate` as its checker entry. Its owned
process captures the original Core and object bytes, consumes the complete
supported object/text, and retains five finite model obligations: satisfiable
caller preconditions, private initialized stack accesses, preserved integer
callee state and stack pointer, normal return to the restored link register,
and the complete zero-extended `x0` result. The checker uses identified Z3
4.15.4. Original query text and source/solver/owner records are separate bounded
evidence artifacts; compact result references do not replace those originals.
The query digest field is `smt2_sha256`.

The additional audited integration scenario keeps both original Core-only
target scenarios, then builds a real source distribution and wheel in a private
directory. It compares every installed Python module and explicitly declared
resource with the admitted source, including the packaged public checker CLI.
Each target uses a fresh Runtime controller, SSH owner and worker state with
the two exact administrator selections. The scenario retains the original
outer CLI stdout receipt, inner worker termination, both immutable input
snapshots and the five complete query artifacts. It compares the same-key proof
replay with the original response and owner inventory. It neither runs another
solver for that replay nor executes either target object.

The installed package preparation has one 60-second observation budget; the
original worker limits, 60-second context and at-most-15-second proof CLI remain
unchanged. Large original proof files are read in bounded `hia_read` pages and
saved separately; they are not inserted into a compact Runtime response.

These conclusions depend on the identified Python object, instruction, stack
and Core models, the solver, and explicit caller/code-mapping assumptions.
They do not establish a complete hardware ISA theorem, final-image or loaded
mapping equivalence, FP/SIMD preservation, process safety, or target execution.
`global_safety_proved` and `execution_authority_granted` remain false. A scoped
`unknown`, `refuted`, unsupported, late or incomplete result cannot satisfy a
required proof. Replaying a completed request observes its original artifacts
and owner; it does not run another solver.

Encoding rederivation, behavioral equivalence, evaluation, adoption and
rollback remain unavailable in this profile. The new check is restricted to
the existing finite scalar object domain and does not enable other ARM64
language, ABI or platform routes.

## Explicit HIA ARM64 lowering and object owners

The original hosted ARM64 target selection can additionally use two
administrator-pinned HIA components: one resolves the finite scalar SSA
program, assigns its slots and frame, and emits its complete A64 text; the
other writes the selected relocatable object container. This is a separate
producer selection. Both components run as Linux x86-64 host images. Neither
the output target nor the worker becomes an ARM-hosted compiler.

Configure all five fields below together, in addition to one of the two
`hosted_scalar_object_profile` target selections. Omitting all five preserves
the existing hosted producer. Partial tuples, unknown owner profiles,
disallowed installation paths, or malformed digests are rejected.

| Administrator field | Required value |
| --- | --- |
| `hosted_scalar_object_owner_profile` | `hepta.hia.program.arm64-scalar-hia-lowering-object.v1` |
| `hosted_scalar_object_lowering_manifest` | Absolute path to the explicit HIA scalar-lowering manifest |
| `hosted_scalar_object_lowering_manifest_sha256` | SHA256 of that complete manifest's original bytes |
| `hosted_scalar_object_container_manifest` | Absolute path to the explicit HIA ARM64 container manifest |
| `hosted_scalar_object_container_manifest_sha256` | SHA256 of that complete manifest's original bytes |

The original helper, selfhost compiler, shared-delivery and selfhost-execution
selections remain incompatible with this ARM route. Neither manifest belongs
inside mutable worker state. The two manifests must name the same compiler
bytes, and each must pass its existing source, image and manifest checks.
Equal compiler digests alone do not transfer a cold qualification between
different source contracts.

Build both components through the corresponding public builders from a
completed cold run of the exact installed Hepta source. For example, from
that source checkout:

```sh
python3 -B tools/build_hia_arm64_scalar_lowering.py \
  --compiler /private/qualification/B3.image.bin \
  --cold-report /private/qualification/hia-cold.json \
  --output /private/installation/arm64-lowering

python3 -B tools/build_hia_arm64_object_container.py \
  --compiler /private/qualification/B3.image.bin \
  --cold-report /private/qualification/hia-cold.json \
  --output /private/installation/arm64-container
```

Use the resulting manifest paths and exact raw-file digests to query the
installed worker with the same selection that Runtime will use:

```sh
python3 -B -E -s -m hepta.hia_agent_worker \
  --installation-manifest \
  --hosted-scalar-object-profile hepta.hia.program.macos-arm64-scalar-object-hosted.v1 \
  --hosted-scalar-object-owner-profile hepta.hia.program.arm64-scalar-hia-lowering-object.v1 \
  --hosted-scalar-object-lowering-manifest /private/installation/arm64-lowering/manifest.json \
  --hosted-scalar-object-lowering-manifest-sha256 LOWERING_MANIFEST_SHA256 \
  --hosted-scalar-object-container-manifest /private/installation/arm64-container/manifest.json \
  --hosted-scalar-object-container-manifest-sha256 CONTAINER_MANIFEST_SHA256
```

Replace both uppercase digest placeholders with the actual lowercase SHA256
values. The Android target uses its existing administrator profile instead
of the macOS profile. If supplied-object semantics are required, add the
existing explicit proof-profile field and its fixed worker argument to both
the configuration and installation query.

Copy the returned worker, backend and catalog pins together. The source
inventory identifies the installed worker; the selected backend identity
additionally includes the two component identities and target/profile
selection. Runtime serializes the complete operator configuration into the
existing profile/request identity and passes the five fields on fixed argv.
The original mutation key still identifies the same operation: changing a
selection cannot silently replace its owner under an existing key. The
eleven tool names and caller arguments are unchanged. A caller cannot
provide a component path, choose its compiler, or turn on the owner profile.

A completed selected `hia_emit` result reports
`codegen_backend: "hia-native-arm64"` and the exact
`hosted_scalar_object_owner_profile`, `target_triple` and
`object_format`. The agent's native-owner build receipt retains the
unaltered public two-owner builder receipt. It binds both complete component
identities, their common compiler digest, admitted Core, actual text and
object bytes, source snapshot, target and publication record. A result from
a configuration without this owner selection must not introduce its marker
or backend label.

Completed selected `hia_verify` results carry the same owner and target
markers. A Core-admission marker records which configuration was selected;
it does not assert that either component was called or that its output has
been proved. With no separate proof profile, only Core admission is
available. With the existing supplied-object proof profile, the one native
claim remains `lowering_refinement` over the exact emitted object and its
original build receipt. The proof artifact additionally binds the owner
marker, `lowering_identity`, `container_identity` and
`compiler_sha256`; its five raw queries and original owned CLI/worker
termination records remain mandatory. No component is re-emitted merely to
verify or replay that proof.

The opt-in hosted integration keeps every previous direct, selfhost,
execution, hosted ARM and supplied-object scenario. It builds the two
components once from the current cold B3 with a single 60-second preparation
cap, retaining a three-second cleanup reserve and original compile receipts.
It reuses the already inspected real sdist/wheel installation. Each target
is then exercised through the actual Rust stdio router and SSH worker under
both Core-only and separately selected proof configurations. Completed
emission and proof replay must preserve the original response and artifact
identities without adding an owner job. Existing request, memory, context,
proof, query and workflow budgets remain unchanged.

This route retains hosted Core admission, packet marshalling, worker JSON,
artifact storage and orchestration. It does not establish a complete
selfhosted backend, target execution, production activation, a sealed host
mapping, or a whole-ISA/ABI theorem. ARM evaluation, adoption and rollback
remain unavailable, and owner selection does not grant encoding or behavior
equivalence claims. Its current source and producer pair require their own
actual Rust and hosted integration results; previous source-pair results
remain attached to those previous commits.

## Explicit HIA Core admission with ARM64 owners (v2)

The v2 selection composes the existing HIA primitive Core admission image with the whole-function scalar lowerer and object container. It remains an explicit administrator choice. The v1 route and the unselected hosted route retain their original selection rules.

The preceding v2 source pair binds Hepta `53e90949dc85aa9677ee1631d12d63c6fbf5ef2c`, source tree `bf2838a1c7eeba0f2cb63c242e08db4f8f38ca7d`. Its source checks, Rust feature-mode tests and installed MCP/SSH records retain their exact original Runtime and Hepta identities. Those records do not qualify a later v3 pair.

| Owner selection | Required administrator fields |
| --- | --- |
| No owner profile | None of the seven owner fields |
| `hepta.hia.program.arm64-scalar-hia-lowering-object.v1` | Original five fields; both Core admission fields must be absent |
| `hepta.hia.program.arm64-scalar-hia-lowering-object.v2` | Original five fields plus both Core admission fields |

The two additional fields are `hosted_scalar_object_core_admission_manifest` and `hosted_scalar_object_core_admission_manifest_sha256`. They specify the absolute path and exact raw-file SHA256 of the Core admission manifest. Runtime passes them only on the fixed worker options `--hosted-scalar-object-core-admission-manifest` and `--hosted-scalar-object-core-admission-manifest-sha256`. Their path, digest, protected-root and mutable-state restrictions are the same as those of the other two manifests. Missing or extra version-specific selections are refused.

Select one of the original macOS or Android object profiles as well. The separate supplied-object proof profile remains optional. Helper bundles, standalone selfhost compilers, shared delivery and shared execution remain incompatible with this composition. The eleven public tools and their caller input schemas are unchanged; these seven fields never become tool arguments.

Build the additional component with `tools/build_hia_core_admission.py` from the same matching-source cold report and B3 used by the lowerer and container. All three manifests, source bytes, images and compiler digests must be admitted before any component entry. Query the actual installed worker using the v2 profile and all seven fields, then use that query's worker/backend/catalog pins together. New source or catalog bytes receive new identities; omission of the new optional fields preserves configuration shape rather than an obsolete source digest.

The composition retains hosted JSON decoding, detached input snapshots, finite ARM target-domain checks, packet marshalling, process control and artifact publication. HIA owns primitive Core admission, scalar lowering and container bytes. Selecting v2 or reading discovery does not by itself prove that admission happened. A completed Core verification retains a separate original observation for the exact canonical Core bytes and all three owners, including its scope, ordinal, completed native entry and return status.

Core admission is not machine refinement or execution authority. Object emission uses explicit v2 builder and agent receipt schemas; its original public-builder receipt includes `core_admission_identity` and `core_admission_observation` alongside the two byte owners and common compiler. An explicitly requested supplied-object proof additionally binds that same observation as `original_core_admission_observation` in its artifact binding. These are retained artifact fields, not invented top-level tool-result fields. The top-level owner marker remains `hosted_scalar_object_owner_profile`, with the selected target/format and `hia-native-arm64` emission backend.

Durable service replay returns the original receipt and observation. It may revalidate Core during service initialization or request handling, so a replay does not imply a total native-entry count of zero. It must not relabel old admission as a fresh entry, regenerate object bytes or repeat proof solving. The Runtime same-job replay and fresh worker requests are recorded separately.

The joint harness keeps all existing hosted and v1 scenarios, then adds four v2 scenes: both targets with Core admission alone and both targets with the independent proof selection. It checks pre-request worker inventories, original Core evidence, a second fresh Core worker, exact receipt readback, actual installed object production, and two additional owned proofs with five original queries each. The original two hosted and two v1 proofs remain in the full campaign. A separate 60-second setup cap applies to building the additional Core component; the original component images are reused with complete before/after identity checks. Worker, proof, query, cleanup and workflow caps remain unchanged. Failure is retained as HOLD without replacement requests.

## Explicit raw Core JSON and packet owners (v3)

This v3 source candidate starts from published Runtime `93269cf7e158d4dd51125c3cee5929af6e3d32d7`, tree `8f8f47c9442139993cadd224dd5cd00bb90cecc7`, and preserves its explicit SSH trust configuration and the corrected guide lookup. Both catalog-consuming workflows select published Hepta `04874475c36ef4548f99bbb9c6948d3bc3e7c0a5`, tree `146b81935adce50218282855464ccdf1cb8f92ec`. The Runtime catalog copies the official Hepta bytes exactly: SHA256 `1487a2ca985e5b99951cc1e2b4bd900c4ff3a4d8de04e64777d564762472f91a`. Runtime family/source projections and this pair's source, Rust and real-worker qualification remain **pending** until the materialized candidate is frozen and tested. The harness obtains each selected worker/backend identity from that exact installed worker, checks its source/catalog/producer binding and uses it in the administrator configuration; no previous pair's installation hash is substituted. Original 692be/53e and 93269/53e records remain separate.

The closed administrator profile `hepta.hia.program.arm64-scalar-hia-lowering-object.v3` requires thirteen owner-selection fields: `hosted_scalar_object_owner_profile` plus six manifest/digest pairs. Existing lowerer, container and Core admission pairs remain. The three new pairs are:

- `hosted_scalar_object_json_decode_manifest` and `hosted_scalar_object_json_decode_manifest_sha256`.
- `hosted_scalar_object_json_canonical_manifest` and `hosted_scalar_object_json_canonical_manifest_sha256`.
- `hosted_scalar_object_packet_manifest` and `hosted_scalar_object_packet_manifest_sha256`.

An existing hosted ARM64 target is also required. Runtime validates complete selection, lowercase SHA256 values and the existing remote installation path policy, then sends identical fixed selections to query and mutation workers. Hepta must validate all six source/image/manifest identities and common compiler before mapping; Runtime itself does not inspect remote images or prove their semantics. All thirteen fields remain absent from the eleven caller schemas.

All six added fields must be present for v3 and absent for default/v1/v2. The original five-field v1 and seven-field v2 configurations stay closed. Omitted fields, including JSON null decoded as an absent option, add no serialization or argv entries. This preserves old identity at fixed installation/catalog pins; a new official catalog is a new installation identity. Helper bundles, selfhost selections, unknown versions and incomplete combinations remain refused.

The two raw-Core-artifact service callers retain the depth-128 outer check and depth-64 Core bound. Intake uses three decoder entries, one canonicalizer and one Core admission entry, with raw/canonical bytes and all six identities retained; packet/lowerer/container entries are zero. Emission admits the current canonical Core and passes those same bytes through one packet entry, one lowerer and one container. Public dict/Program inputs retain hosted snapshot history. Agent envelopes, transport, storage and publication remain hosted.

Public emit/verify metadata reports the selected version, target and format. Actual entry observations remain typed artifacts, not consequences of a marker. The packet SHA is the original producer observation bound by the complete issued build receipt and artifact digest. Retained-result validation does not recover or rehash packet bytes and is not independent packet refinement proof.

Mutation ownership remains tool plus request key. Changing a manifest, digest or version changes request/profile/process identities, not the original owner. Mismatched terminal records are refused. Same-key replay observes the original job and receipt without new intake, packet, lowerer, container or proof entries. Unknown/late/incomplete results remain non-success. The original command limits and 512 KiB worker bound are unchanged.

Core admission grants no machine-proof or execution authority. The separate supplied-object profile still permits only supported native-artifact lowering_refinement with the original five obligations and bounded owner terminal. ARM encoding/equivalence/evaluate/adopt/rollback retain their previous boundaries. This adapter runs no ARM target code.

Six new provider controls and two contract controls cover complete/partial selection, all pins and fixed argv, unchanged mutation owners, schema-valid wrong versions and original Core/proof/execution boundaries. These ordinary transport fixtures are not native/solver results. All old controls and eleven routes remain.

Before qualification, regenerate the Runtime HIA family/source projections from the exact copied catalog and freeze the complete source. Capture actual installed worker/backend pins for every selected profile and preserve their original query responses. Existing v1/v2 scenes do not qualify v3; the new pair needs its own source gate, original Rust gates and real-worker qualification.

The separate `--hosted-arm64-native-json-core-owners` harness flag requires the unchanged v2 flag, which in turn retains v1 and the original hosted Core-only/proof scenes. The draft adds four real Rust stdio-to-SSH scenarios: both targets, each with Core-only and explicitly selected proof delivery. It extends that run's three existing components with only the decoder, canonicalizer and packet images. This additional setup has a separately declared 60-second boundary; it does not enlarge the existing setup, compiler, context, worker or proof limits. All six manifest/image/source identities and public-builder compile receipts must match the same current cold B3.

Each new scenario records a real candidate import from its issued raw artifact, its original diagnostic, then fresh Core verification and object emission. Raw intake observations bind the two actual callers, the depth-128 edit gate and depth-64 Core stages, canonical output and completed counts (decode three, canonicalize one, Core one, zero packet/lowerer/container). These local stage counts do not claim a whole-request native-entry total. A public dict/Program input cannot inherit a raw-artifact history. Actual emission retains its packet/lowerer/container producer receipt. The packet digest remains an original producer observation protected by the complete issued build receipt; no packet is regenerated or independently proved by this capture oracle.

Same-key import, Core verification, emission and proof replay must return the original response with the same durable worker inventory. Fresh Core verification instead retains a distinct original worker and observation, without rewriting the previous success. The two explicitly selected target proof scenarios each issue one fresh supplied-object proof with the original five queries, 15,000 ms and 16 MiB limits. Unknown, late, failed or incomplete originals are preserved and never replaced by a new request. The remaining new scenarios explicitly refuse an unselected proof. No ARM object is linked, loaded, executed or activated.

The eight added Python controls use declared non-executable metadata fixtures and ordinary protocol objects. Their definitions do not establish that a compiler, HIA image, solver or live worker ran. The original 82 controls remain byte-for-byte in the draft; 90 is a definition count pending an actual loader/source gate. The preceding 692be v2 harness also contained a statically confirmed guide-key mismatch: the service registers `native_arm64_owner_guide`, while that harness read `native_core_arm64_owner_guide`. Its one-line correction is retained as a separate reviewed delta, not relabeled as an observed execution failure. The v3 scene uses the real registered key.

## Discovery and use

Call `hia_describe` with `{"section":"manifest"}`. Read its returned resources
with `hia_read`, or use `resources/read` with the exact issued `hia://` URI.
The remaining tools are `hia_artifact`, `hia_context`, `hia_inspect`,
`hia_candidate`, `hia_verify`, `hia_emit`, `hia_evaluate`, `hia_adopt` and
`hia_rollback`. The catalog supplies their exact arguments and result shapes.

`hia_artifact` accepts bounded UTF-8 text. Path capture accepts an absolute path
on the configured worker, or the corresponding registered SSH URI. It uses the
runtime path resolver and refuses foreign hosts, explicit user/port overrides,
relative controller paths, traversal and paths outside the worker artifact roots.
The worker captures a bounded stable regular-file snapshot. No caller path is
used as an executable or output location.

`hia_emit` calls the administrator-selected producer. The legacy Hepta CLI
`hia emit` command is a different command and is not used by this integration. Object
emission, optional linking, native evaluation and adoption have distinct receipts.
Core admission, behavioral equivalence, lowering validation, encoding checks and
measured benefit remain separate claims. Unsupported proof domains stay explicit.

## Durable execution and recovery

Every call is submitted to the existing native process owner with fixed argv and
bounded JSON stdin. Mutation identity binds the tool and caller's `request_key`;
changing payload or installation under that same key conflicts with the existing
owner binding. Read-only calls use a stable digest of their complete arguments and
profile. Original path spelling is additionally bound before normalization.

The adapter first observes the original request. For a new request it uses
`native::execute_or_observe_with_entry`, whose locked owner path never relaunches
an already bound uncertain job, including a concurrent first-call race. The
existing process-group supervisor owns timeout, logs and cancellation.

An initial response may have `status: "accepted"` with its original host/job
identity. Repeat the same HIA tool and unchanged arguments to observe that job and
receive the typed terminal result. `process_status`, `process_read`,
`process_wait` and `process_cancel` remain available through the runtime. A raw
exit code or stdout read is not a validated HIA result.

A terminal result requires the native owner's durable complete-output witness
and a report matching tool, canonical request, profile, source bundle, backend
and catalog. The adapter also checks result subjects and actual output schema.
Missing, truncated, changed or failed worker reports produce `unknown` with the
original operation. Cancellation acknowledgement is not completion. A protocol
error before a job identity can be recovered tells the caller to retain the tool,
request key and arguments; it does not authorize a replacement execution.

`resources/read` uses the same owner and typed validation with a private URI lookup
operation. A pending resource read returns the original operation in error data;
repeat the same URI or use `hia_read`. Resource text is a bounded JSON page with
artifact identity, encoding, content and continuation cursor. Pagination uses
`hia_read` with the original immutable reference.

## Catalog consumers and qualification

`deploy/contracts/hepta-hia-agent-native-v1.json` is the explicit eleven-tool
family contract, with every operation annotation and both schemas preserved.
Catalog readback compares typed canonical JSON, including nested schema values;
JSON booleans cannot be substituted with numerically equal integers. The
independent in-memory tool index is checked by the same typed identity rule.
Regenerate and compare it to a captured actual `tools/list` response with:

```sh
python3 deploy/hia_mcp_catalog.py \
  --native-tools /path/to/actual-tools-list.json \
  --output deploy/contracts/hepta-hia-agent-native-v1.json
```

The capture must contain the complete listing. A `tools/list` result carrying
`nextCursor` is a partial observation and is refused, even if its current page
contains all eleven expected HIA tools. Collect every page before verification
and supply the combined tool array; preserve the original responses separately.
The offline checker does not fetch subsequent pages or establish their custody.

The existing private full-operator facade verifies its entire upstream tool list;
its deployment must pin the complete catalog of the configured server. The
HIA-only family contract is not a replacement for that whole-server pin. The
separate public gateway's reviewed v4 policy is not changed by this source
integration. Adding this file does not deploy a service or change a gateway's
allowlist.

Regression coverage includes argument/subject constraints, u64 generations,
unchanged-request ownership, changed-source conflicts, root and host admission,
report forgery and omitted-output rejection, native-only emission flags, and the
serialized size of maximally escaped read pages. Runtime build/lint/test results
and actual SSH/MCP lifecycle evidence belong to the accompanying qualification
record; source registration alone does not assert those results.

The `HIA native helper contract` workflow independently checks provider/schema
controls with and without the remote-filesystem feature. The `HIA common
candidate native integration` workflow freezes a Hepta commit and the exact
Runtime commit, retains the original cold and language reports, and builds the
identity image only from the successful cold B3 compiler. Its cold qualification
and cleanup budgets remain 180 and 3 seconds.

Both catalog-consuming workflows in this six-owner successor pin
Hepta `04874475c36ef4548f99bbb9c6948d3bc3e7c0a5`, source tree
`146b81935adce50218282855464ccdf1cb8f92ec`. The audited workflow retains
all seven earlier opt-in flags and adds only
`--hosted-arm64-native-json-core-owners`. The explicit thirteen-field v3
selection composes JSON decoding, JSON canonicalization, primitive Core
admission, scalar packet representation, whole-function ARM64 lowering and
object-container components. The v1 and v2 routes, existing target selection
and separate proof selection retain their original rules. The exact official
catalog SHA256 is
`1487a2ca985e5b99951cc1e2b4bd900c4ff3a4d8de04e64777d564762472f91a`.
This source pair requires its own original Rust and actual MCP/SSH
qualification; a published pin or source-only controls do not establish it.

The preceding provenance-repair pair was Runtime
`e8983d4ce1a803e6eeb1777963f58fc8c3523fa8` with Hepta
`af936a9bdc8000d23e060f89df86020266150925`, source tree
`874ee8516435b253c809d836eb5f34bcddf62f88`. It retains its original
results and the explicit provenance inventory for the three transitive ARM
owner modules. The earlier native owner pair, Runtime
`9ba5bb5542ca8f9954659b90fbc1a8b5e280b50f` with Hepta
`5e52a3f1f43f2de78d9ae132e8f6698a5c136e64`, also retains its original results.
Broad Runtime CI now also selects stacked pull requests whose base matches
`feat/**`, with the existing exact-head and prospective-merge gates unchanged.

The historical execution-selection pair was Runtime
`46ee84c1810709fa28b0791a64f13d8303ffe542` with Hepta
`a7a68d6f06dac75012c8d49970a3984231c27a42`, source tree
`2d904fd4dfbccc3442c0aeeeb150f291dd03f042`. It retained the finite hosted
ARM64 supplied-object proof route and separately selected selfhost scalar
shared execution route, with catalog
`946d9b5fb2fbcd6768c6de1810ce03e879d70717bdef1e8640e37e908c9ff140`.
Its original completed qualification remains attached to that exact pair.
The preceding Runtime `84b83a352c0ec92070a2f5594007909313318a18` paired with
Hepta `7fedbee0f186ea3cc1d67987912697d6ce0f30a2` and catalog
`76c33091be14559495262e18ce9d215b3f89728f506fbe7d0f284cf5c4599709`;
its original results remain attached to that earlier pair.
The Runtime source integrates main `7f0d5f16ed0a44fd111e906aad73dbc7cf90ec0d`
with the e142 ARM-object route and this proof selection. Mainline shared delivery,
method constraints, conditional schemas and original controls remain present.
Installed worker and backend identities must be obtained from this exact source
and selection; the catalog or a previous installation pin is not a substitute.

The common lane retains the original direct/helper scene. The audited lane
retains its original selfhost object, actual x86 C consumer and shared-proof
scenes, and keeps both `--hosted-arm64-objects` Core-only scenarios. It also
passes `--hosted-arm64-object-proofs` for two separate installed-worker proof
scenarios. Each ARM target uses its own administrator profile and fresh context
through actual Rust stdio MCP and SSH:
discovery, Core admission, canonical object emission, retained object/header/
symbol/receipt checks, completed-request replay and the original worker report.
An unsupported encoding request must fail specifically in the selected profile's
verification policy; a generic context or budget rejection does not qualify it.
The ARM objects are not linked, loaded, executed or activated. Those scenes do
not convert the separate x86 consumer calls into ARM execution evidence.

This source pair requires its own unchanged cold, language, Rust and actual
MCP/SSH gates. Updating source pins, adding the scenes or passing offline capture
controls does not establish that the joint workflow has run successfully.
The preceding Runtime `e14248d69a2fc873c833ac0b774f4368a2d4d5ef` candidate
froze Hepta `7b5f60a84152f6385507eef9ecc5b08ccfd4cd12` and catalog
`cdcb43ca91e21ba1a20e82d3732d2ac3a60228abd03967f92a20a14ee6100876`.
Its original ARM MCP scenes established object production and Core admission;
that pair did not select the supplied-object semantic proof route.
The preceding Runtime `bda8a2f6484a77321b6a6165ea9427bab09ecbc2` candidate
froze Hepta `a662e1d5572904ffc9cc2861351a81300c2e35cf` with catalog
`c60546de2d9c485c263d8315a6bb7e684a588ae5bfc623c6e8369cca9fe080b3`;
its recorded results retain those source identities.

The preceding object-producer candidate at Runtime
`8f4939d789af000971f9e2bb47bc7e5dd98483ec` froze both workflows at
`d03dc0f22e3e32e91c664d377e284c5fb68640ba`, whose catalog includes the explicit
selfhost object producer. The common lane retains its direct/native-helper
scenario. The `HIA audited candidate native integration` lane additionally passes
`--selfhost-object-producer` to the same disposable hosted harness. Its Runtime source is the exact
pull-request head or push commit recorded by the workflow. It runs for relevant
changes pushed to `main` or the
audited-candidate branches, and for relevant pull requests. Its path filters
include all Runtime source and dependency inputs, plus the catalog consumers
and integration harness. Shared process ownership, transport and output
observation can change HIA behavior without changing a `hia_*` file; those
changes must still exercise the actual MCP/SSH/native lifecycle. A successful
run qualifies the recorded Runtime commit with the frozen Hepta commit. It does
not qualify the latest Hepta main, update the producer pin, or deploy a worker.
Changing that pin requires a separately reviewed producer/source pair.

The added selfhost scenario builds the standalone compiler with the admitted B3
and that run's original matching cold report, then queries its actual installation
with the same manifest selection used in the Runtime profile. It opens the real
Rust stdio router and SSH worker with separate private state, reads the selected
producer's discovery example, and calls context, candidate, Core admission,
canonical object emission and same-producer encoding verification through MCP.
It retains the actual object and checks the build.v2 receipt against the compiler
manifest, executable, cold identity and backend pin. A source-admitted child then
enters the public `hia build --backend selfhost` CLI with that same manifest and
requires byte-identical object output. The harness links the exact MCP-returned
object to a small C caller and executes all 256 u8 inputs of the reviewed discovery
identity example in a separate process, retaining every expected and actual
result, the object and executable hashes, and command outputs. Linking belongs
to this explicit test consumer; this default object-delivery profile returns
`kind: object` with `linker_used: false`. CLI observation is bounded by 45 seconds, with the producer's
original 30-second build limit unchanged; C linking and execution are bounded by
20 and 5 seconds. Commands use the admitted source's bounded capture, which
retains a non-reaped leader until its one process-group cleanup attempt, bounds
both streams and records any capture or cleanup failure. This is process
lifetime control, without claiming containment of detached descendants. This
is a finite ABI execution check, not a performance result
or independent machine-refinement proof. It does not replace any
direct/helper scenario or relax the 180+3-second cold budget, 45-minute job limit,
source checks, hosted-runner restriction or SSH lifecycle. This scenario qualifies
neither selfhost shared/evaluate/adopt routes nor independent machine refinement.

The additional shared scene accepts both `--selfhost-scalar-shared` and the
mainline spelling `--selfhost-scalar-shared-producer`, together with the
existing object flag. It reuses that run's actual cold-built compiler with a
separately selected delivery/backend and private state. Through the actual Rust
stdio router and SSH worker it discovers the restricted profile, freezes a
60-second context, imports the exact u8 identity example, admits Core, emits a
shared ELF, and then requests fresh `lowering_refinement`. It retains the
original object, final image, both receipt families and all five original queries
from each validation. The client independently parses the actual object/final
layout and consumes the requested proof with the selected source's strict scope
checker; it does not run another solver or call the generated shared function.
The scene also retains the mainline same-key proof replay, separate
same-producer encoding observation, and exact evaluation/adoption refusals.
The replay must leave the durable owner inventory unchanged. Both capture
oracles inspect the same original bytes and query records; neither starts
another solver. The original emit and requested-proof worker jobs, terminal observations,
request/profile hashes and complete output streams are retained separately.
The existing direct/helper lifecycle and object/CLI/256-input consumer remain
mandatory. No original cold, worker, SSH, job or process-control budget changes.

The integrated source/catalog pair uses the immutable pins above and requires
its own successful cold/language/real-MCP qualifications. The preceding Runtime
`7cc2e4d94748858628482c96942fafbf91ac9b30` + Hepta
`5da1e2bb58c2f43c7f7998560949ebcce418a90b` pair passed
[common run 48860691917](https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/48860691917)
and [audited run 48860691818](https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/48860691818).
That audited result includes the finite shared delivery and a fresh requested
five-obligation proof, in addition to its build-time proof and original object
consumer. It records zero generated shared-program calls and no adoption.
Those results, and historical 8f/d03 successes, do not qualify the new integrated
source pair. Until those actual hosted results exist, local schema,
configuration and synthetic receipt controls establish only their stated source
and protocol checks, not Rust compilation or an end-to-end MCP execution result.

The mainline history also retains [common run 48862502257](https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/48862502257)
and [audited run 48862502129](https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/48862502129),
completed on 2026-12-11 for Runtime `6774115f7563ec69d32bd4ee0d83eb5119c2ddf0`
and Hepta `89028d51093ad1f2aa4010bda62d7ae2c4285cb6`. Those reports contain
their own object and finite scalar shared observations. The later mainline
pin `1775befa43cdb540e5083e4201cb906ad9ad28e8` and its source-bound gates remain
part of that separate history. None of these older pairs qualifies the
current ARM-proof integration or activates a production worker.

The previous common pin `914bba13ff5a34ce9e0f8c9a34321254bfa4fb1d` and audited
pin `bbc149b477c379b207d689437dd18d5567d5c748` remain attached to their historical
Runtime commits and run records. They cannot qualify the expanded current
catalog. In particular, [run 48762495491](https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/48762495491)
completed successfully on 2026-12-11 for Runtime
`29321e368e8c8a0a3a4c8c18fdc16f5e4129ec65` and the frozen `bbc149` producer;
that run did not exercise this new selfhost-object scenario.

Historical [run 48755853186](https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/48755853186)
completed successfully on 2026-12-11 with Runtime
`6c75846f2e60eec0dbd6e2e254d2157ae8bb79cc` and Hepta
`fb52a84da2fab2687c1d08077c4a95dc72610e77`. That result remains evidence for
that older frozen pair. The newly selected Hepta revision requires fresh cold,
language and real MCP/SSH/native qualification against its accompanying exact
Runtime commit; earlier cold reports or installation observations cannot be
borrowed across source identities. Updating the pin is not a passing result or
a production deployment.

The joint harness uses a disposable GitHub-hosted runner, real loopback OpenSSH,
the existing durable process owner, and actual stdio MCP. It checks exact
request/profile/report bindings, the eleven-tool scripted loop, retained native
lease consumption across rollback, release rejection, restart replay without a
second job, and an intentionally wrong helper pin that remains UNKNOWN under
the same original job across restart. It preserves raw tool calls and owner
observations. Private SSH keys remain outside uploaded evidence. A missing or
failed stage is HOLD; source registration, a native build receipt, and passing
provider tests cannot substitute for this execution evidence.
