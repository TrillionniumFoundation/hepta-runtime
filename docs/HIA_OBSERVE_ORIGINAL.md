# Observe one original HIA operation

The controller route `hia_observe` observes an operation which already has an accepted or unknown HIA receipt. It does not add a Worker command or change any of the eleven/twelve Worker catalog schemas. It is runtime-only and requires the same operator authority as the other HIA routes.

## Input and binding

Supply exactly these fields:

```json
{
  "original_tool": "hia_artifact",
  "original_arguments": {
    "catalog_sha256": "THE_ORIGINAL_CATALOG_SHA256",
    "artifact_profile": {"id": "THE_ORIGINAL_PROFILE_ID", "sha256": "THE_ORIGINAL_PROFILE_SHA256"},
    "request_key": "THE_UNCHANGED_ORIGINAL_KEY",
    "source": {"kind": "utf8", "text": "THE_COMPLETE_ORIGINAL_TEXT"}
  },
  "expected_operation": {
    "host": "THE_ORIGINAL_CONFIGURED_HOST",
    "job_id": "THE_ORIGINAL_JOB_ID",
    "request_sha256": "THE_ORIGINAL_HIA_REQUEST_SHA256"
  }
}
```

All three expected fields are required and extra input fields are rejected. The hash in `expected_operation` is the HIA Worker-request hash returned in the original operation. It is not the native process-request digest.

An existing complete release owner must authenticate the original tool, full original arguments, host, job and HIA request hash. Its lock is opened with `create=false` and held while observing. The observer never selects a release or publishes or consumes a lease. If the complete owner is absent under a selected-release configuration, the result is unknown.

A legacy owner can be observed only when the currently available local preparation reproduces the original Worker-request hash and complete transport-argument hash. Changed or unavailable profiles remain unknown. This route does not synthesize an old profile, infer it from an artifact hash or substitute a new catalog.

The exact job is read through the existing descriptor-safe `check_ref` route under the original start lock. The original host, idempotency key, full 256-bit native request digest and physical host binding must all match before the first remote status read. The native digest and key are separately checked: the canonical process digest does not itself include the idempotency key. An explicit job does not require a whole-inventory scan.

## Output and limits

The versioned response is `hepta.hia.observe-original.v1`. It always states that this call is observation-only and submitted no new Worker execution or launch retry.

- `expected_operation` echoes the caller's required original identity. An echo alone is not evidence.
- `native_binding` is null until the exact retained native record has been authenticated. When present it includes only host, job ID, HIA hash, process digest, execution mode and retained launch state. It contains no argv, environment, stdin, private path or manufactured artifact URI.
- `process_request_digest` is distinct from `hia_request_sha256`. Retained launch metadata is explicitly not authoritative live status, historical execution evidence, or permission to retire a job.
- `response` contains the original validated HIA result or its unknown/pending observation. Complete output uses the existing typed terminal protocol, exact byte pagination, complete final publication recheck and Worker-report validator.
- A missing record, changed binding, inaccessible profile, malformed original envelope or failed observation produces `status:"unknown"`. The MCP result is an error for unknown/rejected outcomes. No branch turns absence into first admission.

Only a genuinely bound pending/running observation can remain accepted. A later unknown cannot be hidden by an earlier accepted snapshot. A successful terminal observation can reconcile a historical launch-unknown record only through the unchanged complete terminal proof.

This route cannot recreate missing output bytes, establish that an old job never ran, restore a deleted artifact, or qualify a model. It does not retire, cancel, adopt, roll back, repair or replace any original operation. A later administrative retirement still requires its own normal API, exact process digest and all original-owner prerequisites.

## Validation scope

The original native observation regressions remain unchanged. Additional tests cover missing binding, required identity fields, argument/host/hash drift, changed job/digest/envelope, redacted failure while retaining the verified process digest, pending semantics, the explicit native host/key/digest gate and a real in-memory MCP missing-binding call which must leave the jobs directory empty.

The existing whole-repository formatting, locked check/clippy and isolated nextest gates apply in both feature configurations. A source patch and passing CI do not establish that a running controller has been upgraded. A deployment using a different Worker catalog or old legacy profile needs a matching reviewed build/backport; this route fails closed instead of changing that profile.
