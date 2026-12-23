# Original launch diagnostics

An uncertain launch remains bound to its original host, job ID and request
digest. Invalid acknowledgements and errors from the actual launch boundary
still return `launch_unknown`; they do not prove that execution failed or
succeeded and never authorize an automatic replacement job.

The controller now retains a `process_launch_diagnostic` event in its existing
owner-private `audit/events.jsonl`. Its outcome uses
`hepta.runtime.launch-diagnostic.v1` and includes the original job, host,
request digest, creation time and unit. `kind` distinguishes an invalid
acknowledgement from a launch error. The diagnostic retains at most 4,096 UTF-8
bytes of the actual JSON acknowledgement or the actual error chain.
`detail_complete=false` means the recorded prefix is incomplete; it must not be
treated as the complete original message.

Raw acknowledgement or error bytes can contain private process output. They are
retained only through the existing private audit writer, with its original
descriptor, permissions and durability checks. Public job metadata and launch
responses keep the existing generalized text. The start response reports
`launch_diagnostic_recorded` when a diagnostic was required; false also carries
a generalized warning. Neither value is terminal execution evidence.

The private diagnostic and job update are handed to the same owned blocking
publisher before the first cancellable await after receiving the launch result.
The diagnostic is appended and synchronized before updating the job record.
An audit failure does not discard the original UNKNOWN record; a job-record
failure does not discard an already persisted private diagnostic. The original
start guard and owner custody remain held until that publication finishes.
A caller cancellation therefore does not turn the operation into a new job.

After restarting the controller, use the existing host and job ID to observe
that original operation. Its private audit event can explain the retained
launch failure, but cannot authorize a retry or change the original status.
A later read or replay does not run a second launch or rewrite the diagnostic.

Earlier installations discarded these underlying reasons. This change cannot
reconstruct a reason that was never retained, and does not identify the cause
of any historical `launch_unknown` observation.
