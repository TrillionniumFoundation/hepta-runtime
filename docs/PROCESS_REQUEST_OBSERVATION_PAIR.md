# Explicit private observation of the original process owner

`private-full-operator-observe-original-v1` adds the existing read-only
`process_observe_request` definition to a separately prepared view of the
retained Full Operator v12. This is an explicit private facade selection. It is
not a new claim about the number of tools in a Runtime binary, a replacement
for v12, or a public-cloud allowlist update.

The default command still selects the unchanged v12 composition. Its native,
predecessor, original legacy and computer owners keep their previous routes.
The immutable v12 file, legacy contracts, cloud v4 contract and cloud allowlist
are not rewritten. `process_observe_request` remains unavailable through that
default view.

The separately selected `private-full-operator-observe-original-current-v1`
profile below is a versioned migration for the seven changed definitions in the
complete catalog observed from Runtime `4a8076880b164e5bc3118bd87f45cc2e45cbfec3`.
It does not change this historical default or any cloud allowlist.

## Prepare from actual, independently pinned inputs

Run `deploy/process_request_observation_pair.py --help` for the complete CLI.
Preparation requires an explicit path and SHA256 for each of these originals:

| Input | Required join |
| --- | --- |
| `--catalog-response` | One complete original JSON-RPC `tools/list` response; no error, duplicate name or next page |
| `--build-receipt` | The original successful locked Rust 1.95 release-build receipt |
| `--source-before`, `--source-after` | Equal original release-source receipts, joined to the build's snapshot digest and exact commit/tree |
| `--runtime-binary` | Actual local executable bytes, size and mode equal to that build receipt |
| `--runtime-config` | Actual local protected configuration whose `state_dir` is the original legacy state |
| `--legacy-contract` | The existing reviewed v4 or v11 legacy view; not a guessed new native catalog |
| `--retained-contract` | The unchanged Full Operator v12 |
| `--observation-contract` | The checked-in single-tool observation contract |

Also supply the exact `--legacy-upstream`, `--legacy-state`, `--source-commit`,
`--source-tree` and a new `--output` file within a task-owned protected directory.
Every artifact is bounded, descriptor-read, digest checked and checked for
replacement during capture. The binary is hashed, never executed. All input
files remain unchanged; publication is create-only and read back before success.

The result uses the specific versioned schema
`hepta.process-request-observation.operator-pair.v1`. It contains an explicitly
derived public view, the complete supplied native catalog and the unchanged
legacy request surface. The public view is exactly the 110 reviewed v12 tools
plus the separately reviewed observation tool. It does **not** say that the raw
Runtime has 111 tools. Every selected legacy definition and the observation
definition must match the complete native catalog byte-for-byte under typed
canonical JSON. Changes to an old definition are refused; adding a tool does
not authorize a schema or annotation rewrite.

The original catalog response remains a supplied, hash-bound observation.
Build/source/binary/config joins establish those input relationships, not the
live server's executable or configuration identity. Such service identity and
installation qualification require their own original evidence. Preparation
records all of those unobserved scopes as false, is `PREPARED`, and does not
activate a service or grant registry-wide uniqueness or replay authority.
No distributable current-source pair can be inferred from a source definition,
an old catalog, a test fixture, or a successful build alone. If an actual complete
catalog from the selected new owner is unavailable, preparation remains blocked.

## Select the same original legacy owner

Keep all existing `chatgpt_computer_operator.py --stdio` arguments, including
the unchanged v12 `--combined-contract`. An operator may additionally provide
all four of the following arguments together:

```text
--process-request-observation-pair /private/task/observation-pair.json
--process-request-observation-pair-sha256 <independently-reviewed-file-sha256>
--legacy-runtime-binary /private/task/bin/hepta-runtime
--legacy-runtime-config /private/task/original-runtime-config.json
```

The existing private HTTP facade shares the same argument parser and builder;
its authentication and loopback listener remain unchanged. These are operator
startup arguments, not MCP request fields. No model request may choose another
URL, credential, configuration, state root or catalog.

Admission rechecks the pair, local Runtime and configuration. Its endpoint and
state must match the existing legacy route. The observation child uses exactly
the same legacy URL and credential as the original `process_start` owner. It
does not query the current or predecessor controller after an unknown result.
The same `ComputerOperatorProxy` child reservation, cancellation and shutdown
machinery forwards the complete original request arguments, including key,
argv, cwd, env, stdin and explicit resource values. It never submits a start,
scans for an owner, adopts one, or retries a missing result.

The explicit `PinnedCatalogView` keeps each child's original selected request
surface, while both existing `NativeProxy` attestation sites verify the entire
new native catalog. Unselected tool drift therefore still refuses a call. There
is no change to `NativeProxy`, dual/layered routing, session recovery, timeouts or
retry logic. The new observation child keeps the existing 38-second transport
bound; the underlying public tool retains its original 15-second observer bound.
Transport failures keep the existing `unavailable`/no-automatic-retry response;
the original tool's `UNKNOWN` content is preserved and authorizes no replay.

## Validation and remaining boundary

`tests/test_process_request_observation_pair.py` uses synthetic build receipts,
inert binary bytes and a no-socket transport fixture. It checks exact routing,
unchanged request data, UNKNOWN/refusal, no fallback, full-catalog drift,
explicit selection, file replacement and wrong source/config/binary bindings.
Those controls neither build nor execute a Runtime. The release workflow adds
them to its existing source-control stage and adds their paths to the existing
PR trigger; its original 5/90/45-minute limits and all original commands remain.

A real release must still obtain its own binary and actual catalog, admit the
configured original owner and execute the same public read through the selected
private facade. This document and a passing source test do not qualify that
future installation. No old Runtime, old v12 service, public gateway or HIA
release result is transferred to the new pair.

## Explicit current catalog migration

The original 4a release observer retained its complete, normal-exit `tools/list`
response and then correctly returned `HOLD`: seven of the historical v11
definitions differ from that response. Besides documentation changes,
`process_start` and `privileged_action` now require `idempotency_key`. The current
profile retains these complete definitions. It neither ignores descriptions nor
removes the new required fields to match an old contract.

The migration uses schema `hepta.process-request-observation.operator-pair.v2`
with the explicit profile `private-full-operator-observe-original-current-v1`.
The older schema/profile combination remains valid only for its historical
contracts. Mixing schema versions, current and historical selected contracts,
or an unknown complete upstream catalog is refused.

| Surface | Count | Catalog SHA-256 |
| --- | ---: | --- |
| Complete observed Runtime catalog | 115 | `4e5fe38bfb73f5bcc55c419b88a5b5c733525b917b8a6eebf582e1fed6f460cd` |
| Original-owner route selection | 50 | `8b0f380cb6840aed6c05de94a3bccb09eea3f2c5fc437d9a6c0162c808efadbc` |
| Each selected native owner view | 69 | `f19950972cdec1f8ebea3083031cbf195787cbc44e433fe1fb238748f4b3aaec` |
| Retained Full Operator composition | 110 | `4419b4aaaa5734b492da792da7b02ea1fa810a1f39284076559afb7790f45ceb` |
| Public view with the observation tool | 111 | Deterministically derived from the exact 110 and the unchanged observation singleton |

The 50 and 69 name sets and every original operation annotation stay unchanged.
The other 41 computer/DC definitions are retained in full from v12. The 115-tool
catalog is an upstream attestation input; it does not authorize exposing its
unselected tools or reassigning them to a retained owner. The current 110-tool
composition remains a private facade view, not the raw Runtime tool count.

`project_current_contracts()` deterministically derives the three new contract
files from the complete pinned response and the original v4/v11/v12 contracts.
It requires all four input catalog hashes, preserves the original names and
annotations, and verifies all three resulting catalog hashes. Captured-wire
controls compare the entire generated JSON files with the checked-in versions:

| New file under `deploy/contracts/` | File SHA-256 |
| --- | --- |
| `hepta-runtime-current-route-v1.json` | `ad60e497c6a0b057a199f6aed87cbf3ff0edaeb593113cd7004cf60f3f259d43` |
| `hepta-runtime-current-native-v1.json` | `b53624209206977645e9e62cc59b45dd1b4613715c26fcb6b7dc8c96957e24c8` |
| `hepta-runtime-current-full-operator-v1.json` | `977800a83e7b51bd7c19aab636d791185894d1162e733eb85aef12232562836c` |

To prepare a current pair, use the existing required input arguments and add
`--profile private-full-operator-observe-original-current-v1`. Select the new
native contract for `--legacy-contract` and the new full-operator contract for
`--retained-contract`. Continue to supply the same unchanged observation
singleton and the selected release's own complete catalog, build/source receipts,
binary and configured original owner. The checked-in captured response is a
source-control fixture; it does not substitute for a new release's observation.

To select that prepared pair in the private stdio or HTTP facade:

1. Keep all three independent original/predecessor/native endpoints, credentials
   and protected state roots explicit. Preserve the original legacy owner of
   `process_start`; the new observation uses exactly that endpoint and token.
2. Select `--retained-backends-current`. Use the new native contract and its file
   digest for `--contract`, `--legacy-contract` and `--predecessor-contract` and
   their corresponding SHA-256 arguments.
3. Select the new route contract with `--legacy-route-contract` and
   `--legacy-route-contract-sha256`, and the new full-operator contract with
   `--combined-contract` and `--combined-contract-sha256`. Keep the computer/DC
   contract and its owner unchanged.
4. Supply the four existing pair/binary/config arguments above together, using
   the exact v2 pair and original owner files. Partial, empty or mixed selections
   are refused before constructing the transport composition.

For this explicit version, all three selected 69-tool native views and the
one-tool observation view attest the complete 115-tool upstream catalog at both
original NativeProxy attestation sites. A change even to an unselected tool
refuses admission. The dual/layered route algorithms, request forwarding,
sessions, cancellation, recovery and UNKNOWN/no-replay behavior are unchanged.
The only new constructor allowance is the exact current 69/50 hash pair;
cross-version or arbitrary pairs still fail.

The existing release catalog stage explicitly selects this current profile;
its source/build/binary joins, three-message protocol, 60 + 3-second observer
budget, all-denied loopback configuration, and original 90-minute release job
remain. This stage observes a catalog and does not prepare or activate a facade.
Every successor must pass its own original catalog stage. Offline captured-wire
and inert SDK controls are not binary, installed-owner or live-service evidence.
