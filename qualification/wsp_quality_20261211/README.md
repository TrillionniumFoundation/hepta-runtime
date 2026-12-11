# Independent quality veto for isolated adapter contests

This Linux research module adds a **necessary** quality gate to the isolated
weight owner. It does not expose a command, MCP operation, model grant, signer
or trading path. No accepted production evidence ships here.

The trusted host freezes the entire contest before outcomes: exact parent,
base and surrounding model semantics, each staged owner transition, protocol,
panel, ordered label slots, evaluator program, costs and thresholds. The host
must bind the actual ordered tokens, serialization, kernel and numeric
environment as part of that closure, not just a semantic JSON digest. The
independent verifier must authenticate this exact contest, panel, measurement
provenance, independence, freeze timing, validity and exposure status on every
use. The library checks structure, hashes, slots, finite scores and interval
consistency. It cannot reconstruct the experiment from summaries or replace
its independent evaluator. A caller-supplied digest or boolean is not a grant.

The profile requires five separately frozen reference arms (exact parent,
prior-only, shifted labels, GD, Adam). Distinct names must identify distinct adapter bytes. All candidates are
adapter-only edits of
the same predecessor under the same evaluation context. For each candidate:

* Veto a post-outcome plan, exposed panel, absent or invalid evidence, failed
  stored-radius or archived affine bound, and failed or unknown current kernel
  protection. Passing an archived affine check alone is insufficient.
* Require **strictly lower NLL** against every control on identical ordered
  labeled slots. Require a **strictly positive lower bound** for every paired
  utility difference using the same missing-outcome assignments and scheduled
  exposure. Neither midpoint differences nor unpaired estimates suffice.
* Maximize the worst paired lower bound among survivors, then minimize NLL,
  then use lexical ID. Neither more candidates nor missing controls relax the
  rule. A 1e-12 arithmetic tolerance checks only that aggregate paired intervals
  are inside the marginal envelope; admission uses no tolerance.

`assess_quality` nominates, it does not publish. Under the actual owner's CAS,
`QualityGatedAuthority` recomputes the complete contest, checks the exact staged
binding, and calls a separate current `WeightEvaluationAuthority` only for
the winner. Both verifiers see the same opaque receipt; a real host may use
the separately qualified VerifiedSelfEvolution bridge and must implement its
full frozen-plan and final-use contracts. No accepting default is provided.
A quality veto records a local rejection audit, never a signed evaluation.
Malformed panels or failed final-use verification return an error without
moving the owner. A post-install rollback still needs fresh independent
regression evidence and current authorization for the exact predecessor.
Interrupted pointer publication follows the owner's journal recovery rules.

## Frozen historical negative qualification

Input SHA-256:
`14896b90eeff7561046e5e7e8a22153d7f7559ce14cdec26c1266fa8623d6b24`.
The driver verifies the actual original parent and original direct1 adapter
bytes. The six historical arms use raw seven-way forecasts, their own mean-Q
packet and 0.1 bp extra fee. This is **not** the new nested path objective, the
rank-reduced proposal or its shrunk F32 materialization. Existing scores and
guards are replayed, not recomputed by reloading the 643 MB base. The other
controls are pinned identities and scores, not locally loaded adapter bytes.
Historical context fields identify the supplied research artifacts, not an
attestation of a complete production model loader.

| UTC day | labeled / scheduled | NLL vetoes / 5 | paired lower vetoes / 5 | owner |
| --- | ---: | ---: | ---: | --- |
| 2026-12-07 | 6 / 40 | 3 | 5 | Rejected |
| 2026-12-08 | 6 / 40 | 3 | 4 | Rejected |
| 2026-12-09 | 15 / 40 | 3 | 3 | Rejected |
| 2026-12-10 | 25 / 40 | 4 | 5 | Rejected |

Each day also fails all six non-score conditions: historical exposure,
post-outcome plan, no independent receipt, strict 0.42 represented radius,
1e-6 archived affine guard and missing physical kernel assurance. The driver
asserts that final-use is never invoked, the rejection outcome is retained,
and the original isolated snapshot and bytes remain exact. These are four
separate descriptive decisions. No independence, confidence interval or live
improvement follows from them.

## Reproduction

From this directory with Rust 1.95.0, use `cargo test --locked` and
`cargo clippy --all-targets --locked -- -D warnings`. The five synthetic tests
exercise deterministic selection, prior and unknown-outcome vetoes, invalid or
substituted evidence, final-use denial, exact predecessor rollback at a fresh
epoch, and interrupted publication recovery. Their accepting authorities bind
only the exact synthetic test fixtures, and are never compiled into the library
or historical driver.

To replay the four negative decisions, supply the exact private JSON and the
existing private directory containing `parent_adapter.safetensors` and
`direct1.safetensors` to `cargo run --locked -- INPUT.json FIXTURE_DIR`.
No raw vectors, weights, private scores, credentials or real grants are in
this change. See `evidence/real_negative_summary.json` for each actual veto and
the retained owner transaction and audit digests.
