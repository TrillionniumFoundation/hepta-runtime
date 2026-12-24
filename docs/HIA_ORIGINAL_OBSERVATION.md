# Explicit observation of an original HIA operation

`process_observe_hia` is a Runtime process tool. It does not change the Core HIA
catalog or the twelve existing HIA tool schemas.

The caller supplies the original HIA tool and its complete arguments, the
configured host, the durable job ID and HIA request SHA256 from the original
operation, and the launch nonce obtained from that job's authoritative
`process_status`. The selected ordinary Worker profile must still be identical.
Selected release and NativeRead profiles are explicitly outside this observer's
scope; no lease or keeper action is performed.

```json
{
  "tool": "hia_candidate",
  "arguments": {"catalog_sha256": "<original catalog>", "request_key": "<original key>"},
  "original": {
    "host": "<original configured host>",
    "job_id": "<original durable job>",
    "request_sha256": "<original HIA request SHA256>",
    "launch_nonce": "<original authoritative 32 hexadecimal nonce>"
  },
  "timeout_seconds": 10
}
```

The illustrative arguments above are incomplete: pass every argument from the
original request unchanged, including its original profile/artifact selections.
An original explicit request key (or the original describe observation key) is
required. Readonly requests that omitted a key are outside this recovery route.
The route revalidates the original tool input and deterministically reconstructs
its original Worker request and native process identity. It does not generate a
new operation key, allocate a job or publish an owner.

A successful response has schema `hepta.hia.original-observation.v1`,
`observation_only: true`, the bound `tool` and `original`, and the complete
original domain `response`. Its top-level `status` mirrors that domain
response. A valid original domain rejection remains a rejection. Missing or
rebound jobs, changed nonces, incomplete publication, failed/cancelled/timed-out
workers, invalid pages and invalid Worker reports cannot become success.
No unknown result enables automatic replay.

This route has no execution, reconciliation or lease-consumption callback.
It requires a complete, durable terminal observation before pages are read,
then retains the existing independent final lookup and exact publication
comparison. It validates the whole original Worker report against the selected
Core contract and original request.

`timeout_seconds` is required and ranges from 1 to 30 seconds. It limits only
this explicit observation. An enclosing producer must subtract elapsed time
from its original total deadline and choose no more than the remaining time.
It must not reset a qualification deadline or repeat the original effect.
Cancellation drops the current lookup/page futures; it does not cancel or
replace the durable job. The default Core behavior for
`HIA_OBSERVATION_UNAVAILABLE` remains unchanged.
