# HIA Agent-native tools in hepta-runtime

The optional `hia_worker` configuration registers eleven HIA tools in the actual
Rust MCP router. The worker emits x86-64 machine code and ELF objects through
Hepta's direct backend. The Agent selects program changes and explicit machine
plans; the adapter runs no profitability optimizer and offers no compiler or
assembler fallback.

The tool family is disabled unless an administrator configures a pinned worker.
The source contract is `src/mcp/hia_tool_catalog.json`. `tools/list` preserves its
input and output schemas, including nullable references and conditional claims.
Both requests and complete worker reports are checked against that contract.

The catalog admits the explicit `primitive_v8_scalar_equivalence` checker method
from Hepta commit `afe74bb794176287cb87b371ac164e1625a71876`. Its bounded pure
scalar v8 domain is separate from independent native refinement. Admitting that
method preserves the required subject, checker installation, native selection,
assumptions and unproved obligations; it does not extend other proof domains.
The catalog also admits `primitive_v8_scalar_call_equivalence` from Hepta
commit `e3fcb662178cbe2f5c49797dd546a1fc81a77543`. This separate profile proves
bounded acyclic direct calls between pure scalar v8 functions. It preserves
the existing profile and proof-subject bindings; recursion, borrowing and
native-byte refinement do not gain coverage from this catalog admission.
A matching worker installation and its actual worker/backend pins are required
when selecting this catalog. The checked-in example remains a configuration
template, and a catalog update does not upgrade an already running service.

## Explicit whole native worker route

The default profile keeps the original Python worker and its frozen catalog.
`mode: "native_worker"` selects a separate installed ELF route and the exact
`src/mcp/hia_native_worker_catalog.json` contract. The runtime publishes that
complete catalog through `tools/list` and uses it at both validation boundaries.
It does not combine the two catalogs. The native catalog preserves the exclusive
Python/native checker provenance variants and the installed typed workspace
formats; it does not admit the later v8 scalar equivalence methods.
The selected native route additionally requires native checker provenance in
each verification result; a schema-valid hosted checker cannot become a native
proof by copying the installation pins.

`config/hia-native-worker.example.json` is a disabled configuration template.
It requires the installed entry ELF's own SHA-256, the launcher runtime ELF's
SHA-256, and the actual worker/backend/catalog/helper identities returned by
that installation. `python_executable` must be absent for this mode. A caller
cannot select or change these paths, images, helper bundles or the mode.

The internal `hia-native-worker` launcher checks its running `/proc/self/exe`,
opens the exact installed entry and helper manifest without following symlink
components, checks their bytes and private file obligations, and seals the entry
in a Linux memfd. It then execs the entry within the original process job while
passing a read-only installed-image descriptor as location authority. The native
entry independently compares that descriptor with its running sealed image and
removes the selector before its own native handoff. The original request stdin,
transport argument digest, installation pins and artifact roots are preserved.
Its accepted `-B -E -s -m hepta.hia_agent_worker` prefix is the native entry's
fixed compatibility syntax; the launcher executes the pinned ELF snapshot.

No second job, alternate executable, renewed supervisor deadline or automatic
retry is introduced. A failed image check, exec, report binding or proof schema
leaves the original operation observable without admitting domain success. The
launcher and configured host remain part of the execution trust boundary.

Freeze or verify the separate consumer catalog explicitly:

```sh
python3 deploy/hia_mcp_catalog.py --mode native-worker \
  --native-tools /path/to/actual-tools-list.json \
  --output deploy/contracts/hepta-hia-native-worker-v1.json
```

This source route does not activate a provider. Actual native installation,
sealed launch, typed MCP lifecycle and replay qualification must identify the
same installed images and runtime source; older Python/native-helper receipts
are separate evidence.

`tests/hia_native_worker_route_external.py` is an independent local qualification
for an already installed native worker. It requires complete Runtime/Hepta source
identities, the actual runtime and entry ELF hashes, and all four installation
pins. Its real MCP/SSH requests use a private loopback listener, client config,
trust file and keys. It observes the existing user-systemd manager and does not
change existing SSH files, services or linger. The original GitHub-only helper
harness remains a separate gate. The local report stays HOLD unless the actual
native tool lifecycle, exact report bindings, same-key restart replay, wrong-pin
refusals and owned cleanup all finish successfully; a syntax check is insufficient.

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

The worker pin is SHA-256 of canonical compact UTF-8 JSON mapping each sorted
`hepta/**/*.py`, `docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json`,
`docs/HIA_AGENT_ASSEMBLY.md` and `docs/HIA_PROGRAM.md` relative path to the
SHA-256 of its bytes. The backend and catalog have separate identities. The
adapter passes all three expected pins on fixed argv; the worker checks them
before creating writable service state and reports actual installed hashes.
This binds the installed Python source. It does not attest the Python executable,
OS, linker, system libraries or hardware firmware.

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
used as an executable or output location. The runtime independently binds a
completed UTF-8 capture to the exact submitted byte length and SHA-256. For path
captures it checks the returned byte count against the requested limit and
requires the caller's expected digest when supplied. A request-bound worker
envelope alone cannot substitute for these observable content obligations.

`hia_emit` specifically calls the direct backend. The legacy Hepta CLI `hia emit`
command is a different command and is not used by this integration. Object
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

An accepted dispatch does not establish that candidate import or any domain
effect completed. The durable owner's `launch_unknown` record and unknown raw
launch outcome remain `unknown`, with the same operation and request key.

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

The joint harness uses a disposable GitHub-hosted runner, real loopback OpenSSH,
the existing durable process owner, and actual stdio MCP. It checks exact
request/profile/report bindings, the eleven-tool scripted loop, retained native
lease consumption across rollback, release rejection, restart replay without a
second job, and an intentionally wrong helper pin that remains UNKNOWN under
the same original job across restart. It preserves raw tool calls and owner
observations. Private SSH keys remain outside uploaded evidence. A missing or
failed stage is HOLD; source registration, a native build receipt, and passing
provider tests cannot substitute for this execution evidence.
