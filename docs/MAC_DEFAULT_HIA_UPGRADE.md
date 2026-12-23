# Mac default twelve-tool upgrade evidence

The Runtime upgrade entry supports an explicit second admission profile:
`hepta.mac.hia.default-twelve-native-helpers.v1`. This profile selects the
ordinary default Worker and its three native identity, journal and slot-ledger
helpers. It does not select the complete-pipeline producer or grant additional
MCP execution capabilities.

The existing complete-pipeline profile and its original qualification remain
separate. The two profiles share the existing durable transition, rollback,
private recovery, configuration custody and loaded Mac process checks. An
unresolved original effect remains unresolved; changing the profile does not
authorize replay under a new operation key.

## Installed helper inventory

Run `deploy/mac_runtime_upgrade.py` from the exact final ordinary Runtime Git
checkout. Its pinned module loader and source identity include all seven files:

- `deploy/mac_runtime_upgrade.py`
- `deploy/mac_private_config_observer.py`
- `deploy/mcp_tool_contract.py`
- `deploy/mac_runtime_upgrade_policy.py`
- `deploy/mac_default_hia_policy.py`
- `deploy/mac_default_hia_source_observer.py`
- `deploy/mac_default_hia_probe.py`

Every imported helper is checked against its literal source digest before its
captured bytes execute. The entry's own digest and all helper digests enter the
original plan, identity comparison and durable ledger. Copying only the old
helper subset fails. A new source version cannot reinterpret a previously
claimed transition as if its old owner had completed.

There is no new Linux release-package profile. The Linux package builder and its
required-file inventory continue to describe Linux executables. A Mac Mach-O
binary requires the original native Mac build and process evidence and is not
admitted through that Linux package qualification. The legacy
`mac_hia_activation.py` entry is unchanged.

## Default configuration constraints

The complete configuration outside `hia_worker` is byte-semantically preserved,
including every host and its permissions. The selected Worker host, state root,
artifact roots, 120-second timeout and 1-GiB memory limit remain unchanged.
Only the exact installed source/interpreter, three source pins and native-helper
bundle selection may change. Unknown fields, mixed producer profiles, aliased
paths, or an installation placed inside mutable Worker state are rejected.

The actual Linux qualification's complete `hia_worker` descriptor must equal
the proposed Mac configuration's descriptor. A successful report using another
host, source directory, interpreter, state root or artifact root is not
transferable. In particular, an earlier controller calling an AI-host Worker
does not qualify a new Worker installation on x230.

## Evidence order and original source admission

The operator collects four ordered, original sessions:

1. An ordinary durable process on the selected Worker host runs
   `mac_default_hia_source_observer.py` for the before phase.
2. The original twelve-tool HTTP qualification runs with the exact proposed
   Worker descriptor, including actual service restart, original-request replay
   and a fresh native slot observation.
3. `mac_default_hia_probe.py` observes the actual Mac controller over stdio using
   the original HIA transport and complete manifest/resource discovery.
4. A different ordinary durable process repeats the source observer for the
   after phase.

The observer invokes the unchanged Hepta `load_candidate` entry before and after
its capture. The candidate must first be prepared by the original Hepta
preflight preparation entry; the observer does not manufacture its admission.
Both Hepta and Runtime are real clean ordinary Git checkouts with exact
commit/tree/blob inventories. An ordinary shallow checkout can satisfy the
original checks; an exported directory plus an old Git receipt cannot.

The complete current source bytes, files, root identities, selected candidate,
configuration, interpreter and all three manifests/images are checked. Physical
metadata uses the existing observer's eight fields: device, inode, bytes,
mtime_ns, ctime_ns, uid, mode and links. Gid is not claimed as an observed field.
The two complete source/physical maps and selected input identities must agree.

Process evidence retains the original start, request digest, owner identity,
terminal records and every stdout/stderr byte. Unknown launch/terminal status,
changed nonce or request, cancellation, missing pages, truncated or nondurable
output, and a missing before/after owner reject admission.

## Cross-host discovery and execution

Mac discovery deliberately emits the new
`hepta.mac.default12-cross-host-preflight.v1` schema with origin
`actual_configured_stdio_mcp_with_remote_source_owners`. It says that local
`load_candidate` was not executed on the Mac. The independently bound remote
source owners are required. It must not be relabeled as the old local v2/v3
preflight PASS.

The policy replays retained protocol responses through the original
`MCPStdio.call` resolver, so an accepted or unknown observation cannot become
completed evidence without resolving the same original owner. It then runs the
unchanged original twelve-tool `scripted_loop` against those retained calls,
including full candidate receipt paging, input-schema validation, verification,
emission, native evaluation, adoption, stale-adoption rejection and rollback.
The intentional typed stale-adoption rejection may carry MCP `isError: true`;
only that original business refusal is allowed, not arbitrary RPC errors.

The fixed restart tail must replay the original candidate and slot response
without new jobs, then create only the one fresh slot observation. Native
journal ordinal 13/stage 5/action 1, ledger opcode 2, full request digest, helper
source/image/manifest identities and persisted rollback state are checked.
These observations do not themselves grant adoption authority or formal proof.

## Source controls and qualification scope

Both Runtime CI Python lanes run `tests/mac_default_hia_policy_tests.py` after
the original Mac upgrade tests. New controls use inert source fixtures and do
not emit installation admission. Their fixed fixture contains the unchanged
original pure transport and owner-evidence source, with integrity checks.

Passing source controls or replaying an older real report only qualifies those
components and recorded formats. A new installation still needs its own exact
Hepta/Runtime source pair, actual Mac binary qualification, complete new
default-Worker execution, ordered source observations, recovery and loaded
process checks before the original state machine can commit it.
