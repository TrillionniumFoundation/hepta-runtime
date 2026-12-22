# Mac upgrade input for an explicit remote worker

The Mac upgrade policy accepts the separately versioned v4 cross-host preflight
only with its complete original evidence. The Runtime binary's product commit
and the worker's product commit remain in `source_pair`. The new preflight and
upgrade implementations are bound by their independently reviewed source byte
identities and `plan.helper_identity`; their publication does not relabel an
already qualified binary.

The unchanged v3 local-source preflight remains valid only under its original
local path requirements. Its candidate and preflight documents cannot acquire
remote source authority by adding fields or changing path strings.

## Additional v4 qualification inputs

The existing `qualification` fields, complete original discovery captures and
native build review are still mandatory. A v4 input additionally contains the
closed `cross_host` reference map:

| Reference | Required original |
| --- | --- |
| `source-before-owner.json` | Complete first ordinary process-owner chain |
| `source-after-owner.json` | Complete second explicitly phased owner chain |
| `observer_payload` | Exact reviewed read-only worker observer Python bytes |
| `preflight_implementation` | Exact reviewed cross-host controller Python bytes |
| `evidence_implementation` | Exact pure verifier bytes shared with the controller |

Each reference has an explicit absolute path and SHA256. The ordinary source
observations are capped at 16 MiB each; implementation files at 1 MiB. These
limits are separate from, and do not expand, the existing discovery or native
execution limits.

The policy reconstructs the full original source trees and verifies every
source-owner request, digest, job, original page cursor and complete durable
terminal. Intermediate unknown or weak success observations cannot be promoted.
The actual controller platform must be Darwin/arm64, and its source, binary,
configuration and catalog must match the native build review and actual MCP
captures. The worker's configured host, remote root, interpreter and full host
policy digest must agree with the unchanged configured host policy.

The original before/after source records must have distinct explicit phase
bindings and agree on complete source bytes, selected producer originals and
installation pins. The controller's monotonic session sequence binds them
around the original discovery transcript without using cross-machine clock
comparisons. Source-only or offline protocol fixtures cannot supply this chain.

## Existing upgrade boundaries

The production worker may move only to an already authorized configured host.
The original time and memory policy remain fixed, all non-HIA configuration
must remain identical, and the private preflight controller/worker states must
differ from production state. All original tools and every issued resource must
be observed through the actual selected Mac binary.

The upgrade controller still emits no positive maintenance admission or native
build review. Service ownership, original intent journals, unknown-effect
handling, selected loaded image and rollback completion retain their original
checks. Old in-progress plans remain bound to their original helper identities;
this new controller is not a replacement implementation for an old plan.

The new pure verifier is included in the upgrade controller's pinned helper
identity. Its scope is evidence validation. It never performs filesystem I/O,
launches a process or generates an installation receipt by itself.
