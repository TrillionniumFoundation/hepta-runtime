# Source-bound HIA current status

The compiler integration, runtime integration, ROG source checkout, installed
controller and active Worker can have different source and image identities.
`HIA_CURRENT_STATUS_INPUT.json` records those observations together with the
proposed frozen pair. Unknown artifact identities remain explicit `null` values.

Run the portable renderer with Python 3.11 or newer:

```sh
python3 -I -B scripts/hia_current_status.py docs/HIA_CURRENT_STATUS_INPUT.json \
  --refresh-github --observed-ledger out/current-observations.json \
  --markdown out/HIA_CURRENT_STATUS.md --json out/current-status.json
```

The refresh reads both main refs, the candidate PR heads, and every page of jobs
for each specifically listed CI run. It stores the complete job and step
observations and their content digests. A failed, unavailable, truncated or
changing inventory stays incomplete. This operation is read-only. `GH_TOKEN` is
optional for local public-API reads and is supplied with read permissions in CI.
It never starts a replacement job, activates an image or changes a stored gate.

The workflow runs when its source or ledger changes and can be dispatched to
refresh the page. It publishes the Markdown page in the job summary and retains
the page, refreshed input and machine-readable decisions as artifacts. There is
no recurring timer. A successful status-generation job means that the report was
generated; consult `all_blockers_closed` and the required-gate table for actual
closure. Add `--require-closed` when a caller explicitly needs an exit failure
while any requirement is open.

## What a closed gate requires

Each required gate must explicitly report success, completeness, an original
evidence reference and SHA-256, and the digest of the complete frozen identity.
Both repository commits and all five artifact roles must be known. Missing
gates, skipped gates, previous commits, changed compiler/checker/catalog/image
bytes, absent evidence and relaxed timeouts cannot be inherited as current
passes. The renderer also refuses duplicate JSON fields and duplicate gate IDs.

The known original execution envelopes are fixed in the renderer: Hepta native
cold has 180 seconds, runtime prepare and native collector each have 900 seconds,
and process inventory has 30 seconds. Cleanup observations are separate from the
cold execution deadline. A caller cannot relabel a 1200-second runtime envelope
as the original 900-second budget. The `system` partition already has its own
unchanged 15-minute workflow budget and is not one of these relaxed owners.

Other original budgets must be recorded from their actual owning source. A gate
without a time budget must explicitly declare `budget_kind: not_time_bounded`.
Live GitHub observations never turn a green job into complete integration proof,
and a new PR head does not inherit a frozen predecessor's passing artifacts.

## Evidence limits and updates

This is an evidence-ledger consistency checker, not a theorem prover, proof of
artifact availability, or deployment authorization. The ledger's evidence
digests must come from retained original outputs. Semantic correctness and the
connection to loaded machine bytes still require their named checker, decoder,
ELF, ABI and execution checks. A profile manifest digest is not a compiler image
digest; a component implementation digest is not a whole runtime image digest.

When a candidate changes, update its source identity and actual artifacts, attach
the original new gate evidence, and retain older outcomes in the observation
history. Do not overwrite old failures with later successes. An installed-image
observation describes that observation's explicit release and source overlay;
refreshing GitHub does not refresh a host's installed image or active Worker.

The initial observation deliberately leaves the proposed frozen artifacts
unknown: runtime #275 retains #274's compiler pin `d3e2c901...`, while the independent Hepta
#1001 candidate is `fd79239...`. The live controller and active x230 Worker also
have older, separately recorded identities. These domains need a real combined
qualification before the page may close the full native chain.
