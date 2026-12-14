# Retained ef881 owner observation

## Source and scope

This source candidate is based on Runtime
`64461e4619ba7baa4db130650ad1d9029bedd813`. It adds one closed compatibility
case for reading an already persisted complete HIA mutation owner in the same
durable controller namespace.

| View | Exact catalogue SHA-256 |
| --- | --- |
| Current default admission and router | `ecbaecaa9cf622ce7a0c3513a8da9861998176f55c9c45a6bb82b7ff9c22cf29` |
| Existing default owner observation only | `ef8811bbcdc763c7cd8729a4429c624db92b1c04c045281fbd7955e35f76c55c` |
| Explicit c703 build | `5fa3f5dd168df0eb4c3017df5326d916da0983ccc70c9ad2f4d862bb9913ca68` |

The retained catalogue is exact original Git blob
`0d0f7746fc5ed99b4f07b634395c9755a0eb9a2d`, stored in
`src/mcp/hia_tool_catalog_retained_ef881_v1.json`. Initialization checks its
254,082 bytes and SHA-256. The current and c703 catalogue files are unchanged.
The c703 build refuses ef881 history.

The private, non-serializable ContractView has only the compiled current view
and this one exact retained view. No public argument, manifest selector,
external catalogue file or server-wide mutable setting selects it. The view
comes from an existing complete FrozenOwner read under the original OwnerLock.

## Identity and authority boundaries

New requests continue to use current profile admission, input validation and
catalogue identity. New owner publication, Admission::frozen, ledger requests
and terminal-consumer bindings remain current-contract operations.

Observation preserves the original tool and transport body, complete
PreparedRequest, stdin bytes, profile and request digests, subject bytes and
digest, authority, job identity and private ledger capture. Changing the
currently selected manifest or executable does not reconstruct the old request.
Revoking new execution and write permission does not redirect its observation.

The guarantee is limited to the same durable controller namespace and retained
host, SSH, execution mode, remote job root and Worker-state authority. Removing
HIA configuration or changing those bindings is refused. Cross-namespace owner
migration and exactly-once execution across independent controllers are not
implemented here.

A partial, invalid or unreviewed owner still prevents replacement. Unknown
catalogues are refused. A retained profile cannot introduce Typed selector
fields absent from the reviewed predecessor.

| Boundary | Validation |
| --- | --- |
| Public router | Current schema and caller authority, unchanged |
| Locked owner read | Complete original owner under its closed view |
| Frozen request | Original caller input, worker input, profile, body, stdin and process parameters |
| Release subject | The same view through parse, validate and selected-profile comparison |
| Recursive schema | The selected catalogue's regex table throughout |
| Completed report | Exact original request and code identity, successful native outcome and selected output schema |
| Pending or unavailable report | The same view, original operation, request identity and observe-original action |
| New publication and ledger | Current view only |
| Terminal consumer | Current view only, independently checked |

Nine of eleven old input schemas are byte-identical to current schemas. The
other two only add candidate format `core-workspace-json.v1` and emit output
`executable`. Thus the unchanged router can pass an old valid request into
owner lookup. The retained view rejects both new forms. The new synthetic
controls assert this exact relationship, including the result-schema branches;
there is no generic future-schema fallback.

Missing original job records, unavailable output, inconsistent job identity or
incomplete reports keep the original operation pending or unknown. Observation
does not select a replacement, publish another owner or launch a Worker.
Existing status and audit bookkeeping is not redefined as a filesystem-wide
read-only operation.

Historical domain completion explicitly skips consume_hia_release_terminal.
The independent ledger and terminal bindings also require current-owner
validation. Historical completion grants no lease-release, retirement or
deletion authority. Existing retained leases remain charged.

## Controls and original failure

The additional synthetic controls cover the closed registry and c703 refusal,
recursive regex selection, exact schema compatibility, current-admission
refusal, complete old body/profile/subject identity, report and unknown-result
identity, lease/terminal refusal, private predecessor bytes and the shared
physical owner lock. They restore a complete synthetic predecessor directly:
current publication intentionally rejects that old catalogue. They do not
qualify an actual Worker, real historical caller, native policy, cgroup proof
or historical lease release.

One existing source test,
`hia_routes_retain_native_owner_admission_and_never_relaunch_an_existing_binding`,
also receives maintenance. Its three stale call patterns predated lock.clone()
and complete PreparedRequest propagation. Its original lookup-before-select,
legacy guarded launch, original-request observation and private-owner/lease/job
publication assertions remain. The strengthened checks cover the same physical
lock, complete original prepared request, consistent ContractView and the
current-only terminal-consumer gate. Source outside that one existing test in
effect_owner_fence_tests.rs is unchanged.

The base's first four-mode stage compiled and reported 139 passing controls
and one failure in that stale fence test. The other three modes did not run.
This candidate neither reruns nor relabels that original result.

## Review and remaining qualification

The verbatim independent review is retained at
`docs/audit/evidence/runtime-retained-catalog-source-20261214-38b4/INDEPENDENT_SOURCE_REVIEW.json`.
It gives source-level GO for four production drafts and the complete
catalogues. The reviewed provider differs only in the compile guard on the new
default-only synthetic test module. That review does not qualify the later
synthetic tests or fence-test maintenance.

This commit is a source candidate. Normal Rust formatting, normal REA source
projection, the four original build configurations and these controls still
need qualification on the exact successor. No host process, Worker, permission
experiment, protocol replay or lease operation was started to prepare it.
The frozen base and original failed-owner records remain unchanged.
