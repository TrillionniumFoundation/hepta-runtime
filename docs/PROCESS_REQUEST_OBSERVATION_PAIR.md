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
