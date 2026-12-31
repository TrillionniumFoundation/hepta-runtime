# Observing ordinary HIA jobs after an installation upgrade

An ordinary predecessor job can have a complete native request record without
the later native-release owner record. The controller can observe that job
using its original catalog and complete administrator profile. New requests
continue to use the current catalog and current producer.

## Selection and identity

`RuntimeConfig.hia_legacy_observation` is an optional independent configuration
entry with exactly these fields:

- `schema`: `hepta.hia.legacy-observation-profile.v1`;
- `profile`: the original ten-field ordinary `hia_worker` profile;
- `profile_sha256`: SHA-256 of the canonical JSON bytes of that entire profile.

The original profile contains `host`, `python_executable`, `working_directory`,
`state_root`, `artifact_roots`, `worker_sha256`, `backend_sha256`,
`catalog_sha256`, `timeout_seconds` and `memory_max_bytes`. Every field is
required. There are no defaulted missing fields, component overrides, release
selection, recursive profiles or caller-supplied administrator fields. Copy
these values from the retained original configuration; a catalog digest alone
cannot reconstruct the original request.

The reviewed predecessor catalog is
`61325aadc2fa6740c84037227c9410f5e299267d908cfbbd0be6b05eedfbfbf8`.
Its complete immutable bytes are retained separately and checked before use.
This observation profile is unavailable under the C703 build contract. It is
also deliberately separate from the registry of historical native-release
owners: an ordinary request record does not establish a release owner.

Omitting this selection preserves current configuration serialization. Adding
it does not change the current worker profile, current public catalog or
current worker request bytes. The whole runtime configuration still records
the administrator's additional observation selection.

## Ordinary tool routing

Retry the original catalog-bearing tool request with its original arguments
and original request key, where present. Runtime selects observation before
any HIA owner acquisition. It reconstructs the original worker request,
stdin, transport digest, fixed argv, environment and resource parameters.
The complete native request digest must match the already-existing record.
Existing native observation also binds the configured host destination,
state namespace and execution mode.

The observation path has only native request lookup and terminal read
operations. It cannot start a process, publish a HIA owner, acquire a release
lease, repair a record or invoke a terminal consumer. Missing records,
conflicting bindings and incomplete observation envelopes produce a
structured refusal with `retry_action=observe_original`. A refusal does not
invent an operation identity or fall through to new admission.

A terminal result retains the original report's request, profile, catalog,
worker and backend bindings, exit status and complete-output checks. It is
validated against the original catalog. Current output validation is not
used to reinterpret a predecessor result.

Source paths in the original request are reconstructed as identity data and
are never reopened by this observer. New artifact capture still checks the
current read policy. Ordinary native-job observation has its existing
log-read authority; it does not obtain source-file or execution authority
from an original path. Normal MCP request audit and result-retention records
remain part of the controller's ordinary request handling.

## Deployment and verification scope

The normal MCP tool surface still requires a configured current `hia_worker`.
A configuration containing only `hia_legacy_observation` does not expose HIA
tools. Current discovery describes the current producer. Requests such as
`hia_describe` that have no caller catalog selection are not routed to this
predecessor observer.

A current selected native-release profile can retain tool visibility after
new execution and write permissions are revoked, subject to all existing
configuration rules. A plain current worker profile continues to require
its original executing and writable host policy. The observer does not
relax either admission rule.

`hia_legacy_observation_tests.rs` verifies independently fixed predecessor
request digests, unchanged current serialization, closed administrator
selection, complete native binding, refusal before terminal access and old
terminal-report validation. Its native observations and report bytes are
synthetic source controls. They do not establish a production upgrade.
Deployment additionally requires a qualified current binary, the retained
original configuration and native job, real ordinary MCP replay, unchanged
original job identity and retained original output. Existing installation
and release-activation gates remain required.
