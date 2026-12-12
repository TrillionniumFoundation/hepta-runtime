# HIA Agent-native tools in hepta-runtime

The optional `hia_worker` configuration registers eleven HIA tools in the actual
Rust MCP router. By default, the worker emits x86-64 machine code and ELF objects
through an administrator-selected HIA producer. The default is Hepta's direct backend;
an explicitly pinned standalone selfhost compiler supports a bounded canonical
object path and a separately selected scalar shared-image delivery. The Agent
selects program changes and, for the direct producer, explicit machine plans.
The adapter runs no profitability optimizer and offers no implicit compiler or
assembler fallback.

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


## Hosted ARM object emission

An administrator may set the optional `hia_worker.hosted_object_target` field to
one fixed target for this worker:

| Value | Object target |
| --- | --- |
| `macos-arm64-scalar-xor-object-hosted-v2` | Mach-O, `arm64-apple-macos13` |
| `android-arm64-scalar-xor-object-hosted-v2` | ELF, `aarch64-linux-android` |

The configured worker host remains Linux. These selections cross-emit objects;
they do not select a remote execution destination or permit generated ARM code
to run. The target is an administrator field, never a tool argument, executable
path or environment override. Each worker instance has one selected target.
The existing eleven-tool catalog and schemas remain unchanged.

Obtain the installation pins from the matching Hepta worker with the same
selection:

```sh
python3 -B -E -s -m hepta.hia_agent_worker \
  --hosted-object-target macos-arm64-scalar-xor-object-hosted-v2 \
  --installation-manifest
```

Set that exact target and all returned worker/backend/catalog digests in the
runtime profile. The selected target and actual installed worker source enter
the backend identity. Runtime also retains the target in its private profile
and original request identity. Omitting the field preserves the previous
default-profile serialization and worker argv; selecting another target does
not allocate a fresh mutation key for an already used tool/request key.

These profiles accept only canonical object emission through the matching
hosted XOR v2 producer. Shared output, Agent machine plans and completed
evaluation/adoption/rollback are refused. The worker additionally refuses
foreign buffers, target-incompatible inspection, slot/lease execution and
cross-target completed-result replay. The adapter does not accept a
lowering-refinement result other than `unsupported` for these targets.
Core admission or exact object reproduction is not an ARM machine proof.

A hosted object target cannot be combined with any selfhost compiler,
delivery/linker or native-helper selection, including incomplete selections.
Unknown and empty target strings are rejected. The original default and
selfhost producer contracts are unchanged.

Source/provider tests and object emission establish only their stated scopes.
Actual MCP transport, complete source gates, hardware qualification and
production installation require their own source-bound observations. Earlier
Mac/Android hardware results retain their original commit identities; this
configuration field does not transfer or renew those results.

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

Without a shared delivery selection, this selfhost path admits primitive v8
scalar Core with `codegen.kind: "canonical"` and `output_kind: "object"` only.
A completed result must report `codegen_backend: "hia-selfhost"` and
`linker_used: false`; the runtime also requires the absence of `delivery_profile`
and checks that the reported producer matches the configured one. Agent plans,
evaluation and adoption are not part of this selfhost slice. Unsupported
requests retain a diagnostic instead of a direct-producer fallback. The Python
worker, JSON protocol, journal and persistence remain hosted.

Object production does not extend the MCP verifier's independent Safe Core
machine-proof range. That existing entry remains the advertised v1 shared-image
profile; a selfhost object or a build receipt does not become an independent
machine proof merely because emission completed.

## Explicit broad selfhost scalar shared delivery

The standalone object producer can also feed a separately pinned GNU linker for
`output_kind: "shared"`. Select all three additional administrator fields:

| Field | Value |
| --- | --- |
| `selfhost_delivery_profile` | `hepta.hia.agent.selfhost-shared-scalar.v1` |
| `selfhost_linker` | Absolute path to the installed linker |
| `selfhost_linker_sha256` | Lowercase SHA-256 of the exact installed linker bytes |

The compiler manifest pair remains required. The triple is all-or-none; an
unrecognized profile is rejected. The linker must fit the configured host read
policy and remain outside protected roots and mutable worker state.
`config/hia-worker-selfhost-broad-shared.example.json` shows the complete selection.
The runtime places these values on fixed argv and in the full profile and request
identity. They are not model-call arguments or environment overrides. Changing a
linker or delivery selection under an existing mutation key conflicts with that
key's original body.

Obtain the installation identities for this exact selection:

```sh
python3 -B -E -s -m hepta.hia_agent_worker \
  --installation-manifest \
  --selfhost-compiler-manifest /srv/hepta-install/selfhost-compiler.json \
  --selfhost-compiler-sha256 ACTUAL_LOWERCASE_MANIFEST_SHA256 \
  --selfhost-delivery-profile hepta.hia.agent.selfhost-shared-scalar.v1 \
  --selfhost-linker /srv/hepta-install/ld \
  --selfhost-linker-sha256 ACTUAL_LOWERCASE_LINKER_SHA256
```

Use the returned backend identity, which binds the selected compiler and shared
delivery; the object-only backend pin is not interchangeable. The worker checks
the selected linker bytes before invoking a sealed memory-file snapshot. The
linker's dynamic loader and system libraries remain external dependencies of
that executable; pinning the linker file alone does not attest them.
A completed shared result requires
`codegen_backend: "hia-selfhost"`, `linker_used: true`, and the exact selected
`delivery_profile`. A selected shared profile still permits object emission;
that result retains `linker_used: false` and no `delivery_profile`.

This delivery admits one effect-free primitive v8 scalar function/export with
an acyclic control-flow graph and the worker's explicit wrapping, nontrapping
operation allowlist. It retains the standalone compiler's original object and
links that object into a shared ELF image. The worker replays the complete object
and linked-image checks for this delivery. Linking is explicit; an external
assembler, LLVM fallback, or a claim that GNU linking is selfhosted is not added.

Independent machine validation is a separate `hia_verify` request with
`subject.kind: "native_artifact"` and `claims: ["lowering_refinement"]`.
The method `independent_selfhost_scalar_machine_validation` names the worker's
bounded no-import ELF profile: one primitive v8 unsigned/bool acyclic function
with at most six SysV integer argument words. The worker checks the exact retained
Core, original object and final shared image with independent Core/x86/ELF models
and five solver obligations; it does not establish this claim by producer
reemission. Read the discovered validation profile for its limits, assumptions
and unproved obligations. A `proved` result keeps both `global_safety_proved`
and `execution_authority_granted` false. Accepting the method in the catalog
does not itself qualify a worker installation or a particular proof.

Successful emission or a scoped proof does not qualify native evaluation,
adoption or rollback for this profile. The runtime refuses completed
`hia_evaluate`, `hia_adopt` and `hia_rollback` reports under every selfhost
selection, while preserving honest rejected diagnostics. The worker protocol,
journal and persistence remain hosted. Broader Core programs, other platforms,
and selfhost slot lifecycle require their own implementations and qualification.

The audited-candidate CI also runs the existing joint integration driver with
`--selfhost-shared`. It keeps the original source-only cold report and all source
admission checks, constructs the selected standalone compiler from that report,
then calls the actual Rust stdio MCP router through disposable loopback SSH.
The scenario reads both object and ELF through MCP, checks encoding replay,
requests the separate independent machine proof, retains all five original
solver-query artifacts and checks the original object/final-image binding,
executes the exact returned ELF for all 256 inputs of its u8 fixture through an
independent C caller, and confirms that service evaluation remains rejected.
It then restarts the runtime and replays the original emission without another
job. A wrong linker pin must retain its original failed operation across restart.
This is a finite fixture qualification; the C caller is test infrastructure.

## Explicit scalar shared producer

The optional administrator field
`hia_worker.selfhost_delivery_profile: "selfhost-scalar-shared-v1"` selects a
separate finite delivery profile with the same pinned compiler manifest and
digest. See `config/hia-worker-selfhost-shared.example.json`. This field is
never a tool argument. The exact value and paired compiler pins are required;
omitting it preserves the canonical object producer and its serialized profile
shape. A changed delivery selection changes the profile and request digests
while retaining the original mutation key and owner conflict rules.

Probe this worker with the same three fixed options the runtime will forward:

```sh
python3 -B -E -s -m hepta.hia_agent_worker \
  --installation-manifest \
  --selfhost-compiler-manifest /srv/hepta-install/selfhost-compiler.json \
  --selfhost-compiler-sha256 ACTUAL_LOWERCASE_MANIFEST_SHA256 \
  --selfhost-delivery-profile selfhost-scalar-shared-v1
```

Use the resulting installation pins for that selection. This profile accepts
explicit primitive v8 Core with exactly one pure `u8` argument and result,
one straight-line block and at most 64 operations. It has no imports, borrowed
entries, foreign exports or Agent machine plans. The native compiler emits the
actual object; GNU ld links the closed shared image; the independent supplied
byte checker must complete all five obligations before publication. The whole
RAX result, including arbitrary input high bits, is within the stated model.

Discovery exposes the selected backend, validation profile, example and
`selfhost_shared_guide`. The existing `hia_emit` tool accepts canonical
`shared` output for this selection. Completed results identify
`codegen_backend: "hia-selfhost"`,
`selfhost_delivery_profile: "selfhost-scalar-shared-v1"` and
`linker_used: true`. The runtime binds these fields to its configured selection;
the result still has `native_execution_observed: false` and `adopted: false`.

The v3 build receipt retains the actual compiler object, final shared image,
linked receipt and original query artifacts. A subsequent `hia_verify`
request for `lowering_refinement` on that exact native subject runs a fresh
independent check with method
`independent_selfhost_scalar_shared_validation`. Its five retained queries
cover nonvacuity, modeled memory bounds, SysV state, modeled termination and
all-input Core-to-final results. The adapter binds this method to the selected
delivery profile. `encoding_check` remains a separate same-producer comparison.
An exact retry observes the original result and does not become a fresh proof.

The proof depends on the declared Python Core/x86/ELF model, checker, pinned
solver, caller and loader assumptions. It establishes no whole-language
soundness, universal safety, actual loaded-byte observation or whole-worker
self-hosting. Both `hia_evaluate` and `hia_adopt` refuse for this selection.
No installed runtime configuration is updated by enabling this source feature.

The existing hosted joint harness adds
`--selfhost-scalar-shared-producer` alongside its required
`--selfhost-object-producer` control. It preserves the direct/native-helper
scenario and the original public CLI/object/256-input consumer scenario. The
new scenario separately checks real stdio MCP and SSH delivery, the exact
object/final/query bindings, original proof replay and the closed evaluation
and adoption routes. Its source-bound cold, language, transport and cleanup
gates remain required. Unit fixtures or earlier object-only qualification do
not qualify this new source pair.

### Narrow and broad configuration boundaries

The administrator may instead select `selfhost-scalar-shared-v1` with the same
paired compiler-manifest fields. This selection is profile-only: both
`selfhost_linker` and `selfhost_linker_sha256` must be absent. A partial or complete
linker pair is rejected, including a correctly pinned broad-profile linker.
`config/hia-worker-selfhost-narrow.example.json` shows this distinct selection.
The existing broad profile still requires its complete three-field selection.

Use those returned identities; the object-only and broad shared backend pins
cannot substitute for the narrow selection. The runtime includes this profile
in the complete request identity and fixed worker argv. The Agent cannot select
the delivery, compiler, linker, or their pins through tool arguments.

The completed outputs and independent methods remain separate:

| Selected delivery | Completed output | Required marker | Native lowering method |
| --- | --- | --- | --- |
| Broad shared | canonical shared | only `delivery_profile: "hepta.hia.agent.selfhost-shared-scalar.v1"` | `independent_selfhost_scalar_machine_validation` |
| Broad shared | canonical object | neither marker | remains outside shared machine validation |
| Narrow shared | canonical shared | only `selfhost_delivery_profile: "selfhost-scalar-shared-v1"` | `independent_selfhost_scalar_shared_validation` |

The schema requires exactly one marker for linked selfhost output, and neither
marker for other outputs. The provider additionally requires the marker and
native lowering method to match the administrator's selected producer. A
schema-valid broad proof cannot satisfy a narrow request or vice versa. The
same binding applies to unknown and unsupported results; a budget-limited
machine check retains its selected checker method. The separate behavioral
equivalence method `context_budget_exhausted` can only report `unknown`.

The narrow method retains its complete scoped assumptions, unproved
obligations, installation identity and evidence references. It grants neither
global safety nor execution authority. The runtime keeps all selfhost
evaluate/adopt/rollback completion guards closed. Existing object/broad
qualification receipts do not qualify this additional selection; it requires
its own matching source, compiler, actual router and hosted worker evidence.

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

Both candidate workflows freeze Hepta at
`6774d3f836d5b48f653fd31dee26d31c56e8c912`, whose catalog contains both explicit scalar shared profiles.
The audited lane preserves the main paired `--selfhost-object-producer` and
`--selfhost-scalar-shared-producer` scenario. The separate
`HIA audited candidate native integration` workflow retains this literal
`HEPTA_SOURCE_SHA`. Its Runtime source is the exact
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

## Separate object and shared qualification scenarios

The audited-candidate workflow keeps the original direct/native-helper run with
`--selfhost-object-producer` and its paired `--selfhost-scalar-shared-producer`
control, a separate `--selfhost-shared` invocation, and the distinct
`--selfhost-narrow-shared` qualification. Each top-level scenario has its own
output directory, result and retained operation ownership. The three top-level
selection flags are mutually exclusive; an ambiguous invocation is rejected
before source admission or any scenario starts. Both workflow pins must identify
the same reviewed Hepta source. These are finite, source-bound qualification
paths, not a deployment or a transfer of historical receipts to new source.

The narrow scenario uses only the compiler manifest pair and
`selfhost-scalar-shared-v1`, with a pure u8 single-block workload. Its real MCP
session checks the exact narrow marker and discovery scope, retains the original
object and shared bytes, requests fresh independent lowering refinement, and
reads all five original SMT queries for both publication and requested proof.
It separately checks canonical shared-only admission and rejection of
`hia_evaluate`, `hia_adopt` and `hia_rollback`, even when scoped proof receipts
are supplied. The scenario does not load or call the generated shared image.
The existing broad shared scenario retains its own independent native caller.
These checks run through the real Rust router and worker only on the authorized
GitHub-hosted runner; local synthetic evidence controls cannot qualify that
session or replace its source-matched cold prerequisite.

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
to this explicit test consumer; the selfhost emit API remains object-only with
`linker_used: false`. CLI observation is bounded by 45 seconds, with the producer's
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
