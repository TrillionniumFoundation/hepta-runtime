# Reviewed assembly-to-pipeline handoff

This qualification sends the unchanged reviewed loop/call fixture through two
separately selected ordinary MCP workers. It uses the existing public protocol
and the existing object consumer. It does not select both profiles in one
worker or install a production profile.

## Original source and two requests

The first worker selects the native assembly parser and renderer from the same
matching-cold helper bundle. A fresh `hia_candidate` request imports explicit
`hia-asm.v2` / `hepta.hia.program.v8` source for the original object consumer's
`sum_to`, `probe_zero`, `probe_five` and `probe_eight` functions. The qualifier
retains the actual returned canonical Core and every source-map page. An
independent hosted reference checks the exact source, Core and position bytes.

The helper qualifier opts in with `--write-reviewed-core-handoff`. That option
requires both `--native-assembly-core` and `--native-assembly-renderer`; partial
selection is rejected before creating an output directory or starting a process.
The first scene admits this candidate without evaluating or adopting it.

The second qualifier selects the existing
`hepta.hia.agent.complete-pipeline-source-object.v1` profile in a separate
ordinary MCP process. It reads the actual retained Core bytes and passes them
unchanged through the original `core-json` / Core-v8 candidate route. It requires
`--assembly-core-handoff`, `--expected-assembly-core-handoff-sha256` and
`--execute-reviewed-object` together. A prepared-context continuation cannot be
combined with this route. The original reviewed object consumer supplies the
separate target execution authority and retains its original cases and limits.

## What the handoff binds

The handoff includes the original source, canonical Core, diagnostics, discovery,
map index and every map page, plus complete public artifact-read cursor chains.
It binds the exact Runtime and Hepta commits and trees, Runtime binary, catalog,
cold report and source binding, and both native component source/image/manifest
identities. The original worker stdout/stderr, profile, request digest, owner,
complete terminal and same-owner replay before and after restart are retained.

The original handoff has a private directory with mode `0500` and single-link
regular members with mode `0400`. Its manifest digest is passed explicitly.
Every bounded read checks original file identity and content, and the qualifier
rechecks the directory and members after each consumption and second-worker
restart. Rewriting identical bytes, replacing a member, adding a member or
changing a mode invalidates that observation.

The second report binds its original request/profile/worker chain to the first
and requires the first Core bytes, second input bytes and second canonical Core
bytes to be equal. The two profile identities and original job owners must be
distinct. The original complete-pipeline guard against simultaneous helper
selection remains in force.

## Qualification boundary

Authored unit fixtures test deterministic misbindings and custody failures; they
are not evidence that native code executed. Actual execution is recorded only
by the ordinary MCP qualifier and unchanged reviewed object consumer, using the
published exact source pair and its own successful original run.

The handoff grants no evaluation, adoption, slot, model or production authority.
It does not establish a same-worker combination, an entirely native worker,
all-input refinement, general program equivalence or cross-platform execution.
The native audited CI route preserves its existing prerequisites, cases and
60-minute outer deadline while adding this separate original consumer scene.

## Existing development hosts

Both qualifier commands also accept the explicit
`--environment-profile existing-dev-ssh-v1` selection, together with
`--existing-dev-root` and `--existing-dev-ssh-target`. The root must be a canonical
directory owned by the current non-root user without other writers. The target
must identify that same user at an explicit `127.0.0.1` SSH port. This route uses
the existing `ExistingDevSSH` observer and checks the original effective policy,
SSH inputs, same-user/same-boot file identity and user-systemd resource properties.
It does not create or change a daemon, key, known-host entry, linger setting or
system policy. Authentication or host-key refusal remains a failed prerequisite.

The native-helper qualifier rejects disposable setup flags and GitHub provenance
markers when this development profile is selected. Its default GitHub route and
all original worker, context, source-admission and consumer limits remain in
place. Reports retain the selected environment and observed provenance fields.
Development observations qualify only their exact source, binary and original
run; they do not replace the independently queued GitHub qualification.
