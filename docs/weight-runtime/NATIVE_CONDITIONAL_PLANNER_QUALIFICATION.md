# Native conditional Q147 planner: implementation and qualification

This increment adds a Rust conditional planner and an authenticated `weight_program_plan` MCP operation. It builds on the full 244-word family in PR #249. The planner uses a bounded affine summary and emits a typed program; a separate full-network transaction recomputes hidden states and policy values before accepting an edit.

The actual qualification completed one native planning call, one strict-gain transaction, and one flat-root transaction that restored the complete original bytes. The numerical proposal contains **16 negative exact constraint slacks**. This is a proposal qualification, not a certificate of exact feasibility, universal quality improvement, or global nonconvex optimality.

## Source and execution identity

| Object | SHA-256 |
| --- | --- |
| Public source increment, 528,007 bytes | `669668a115436c9773f47983f8d6bdcf62eae4bdb10dee0eae18b43d2a643e41` |
| Core source binding | `41a8acfe544e175c3b82baff59782fb6737663ab5a74c89e9c0ea53d1d8cdf98` |
| Full qualified Runtime source binding | `558988db4a101a18e88fdf53bb10c71ec5c2bfadd152bd409714d645789dd7f3` |
| Qualified Runtime executable, 25,297,640 bytes | `3664a9845183d6ee70fc1e7431bcf4cf943c63387a5a985177a05e9b8314ccf9` |
| Frozen actual qualification protocol, 6,261 bytes | `bf26729b66eaeb51667d95296ccaabe2e61e5d41935160e904818770d43865da` |
| Actual result, 5,209 bytes | `32f57ba339477974ef014a3f81dcf21ad86207268dea8f3d7c80a3781273322c` |
| Whole child-tree resource result, 971 bytes | `393e71267714de78870c7100692f28800a4226bea14ab565d0dd6ad2c7390f1a` |
| Final Runtime gate result, 4,953 bytes | `51773a9f41b45cf3381f8d3ce6a32109c20ed4933ef82170ec91ba41ec14ea3b` |
| Private evidence archive, 19,614,346 bytes | `7dae713c80fdd9aea32edff46bcdcd19f6d245d05e8442bf326dc11794d4272e` |
| Private archive member index, 586 members | `e40e7cebb0ebaa906da3613ec6c493d32122e7ea899d133c27cfef1952be04be` |

The qualified implementation is based on Runtime commit `d3d75c30719db966b004756f610007a7c723729e`, with the previously qualified owner and full-network increments. This public increment is stacked on `0aedba0dfae7c966623b827bbffef3a199cb9c4d`. Public source and generated documentation contain no private checkpoint bytes, datasets, credentials, or host paths. Private evidence was retained and every archive member was decompressed and rehashed; no public upload of that archive is implied.

## Conditional mathematical contract

The admitted summary fixes all of the following:

- The complete original anchor checkpoint, fixed-family identity, zero charge column, and all 49 stored B-head words.
- Exactly 147 Q coordinates, between 1 and 2,048 affine rows, finite coefficients with absolute value at most 4, and finite bounds with absolute value at most 256.
- The complete problem wire, named and ordered source commitments, their byte counts and hashes, and the summary dimensions, using domain-separated length framing.
- The existing 244-word family budgets: `4 * head_delta_squared <= original_Q147_squared` and a separate charge-column budget. These are checked on actual stored candidate words.

Rust QR computes a numerical proposal. The owner then uses the typed parameter runtime to materialize the candidate and re-admits the complete JSON model. It computes every constraint slack with the fixed-width exact dyadic arithmetic from **actual candidate minus anchor words**, rather than a rounded solver delta. The internal typed state is restored after constructing the plan result.

The returned five-instruction program zeroes the charge column, updates Q, and installs the bound B head. The planner reports numerical status, exact aggregate slack diagnostics, budgets, source identity, and the requirement for a subsequent full-network transaction. A ready proposal does not set `program_accepted`, `policy_quality`, or a global-optimality claim.

Source hashes establish identity and consistency. They do not prove that the supplied affine rows were correctly derived from physics or that the source data are representative.

## Actual authenticated MCP qualification

The frozen engineering inputs were selected from already recorded GEN cases to exercise both acceptance and rollback. They are not a fresh quality study.

| Item | Observed result |
| --- | --- |
| Native optimizer dispatches | 1 |
| Full-network transaction dispatches | 2 |
| Total native worker dispatches | 3 |
| Durable wrong-operation rejection, without a worker | 1 |
| Total durable terminal receipts | 4 |
| Known graph states in the two cases | 655 and 437 |
| Native hidden rows and head rows | 2,184 each |
| Exact policy evaluations | 4 |
| New worlds / gradient steps | 0 / 0 |
| First engineering case | Strict root gain; candidate accepted |
| Second engineering case | Flat root; rejected and whole original bytes restored |

The 147-word solver point matched the previously sealed native QR proposal. The materialized complete candidate matched the sealed native candidate. Five budget and norm fields matched an independent Python `Fraction` calculation.

The independent audit recomputed all 707 constraint slacks. Sixteen were negative; none were exactly zero. The minimum was row 160:

```text
-986122019807919788971 / 166153499473114484112975882535043072
```

The negative row indices were `17, 87, 116, 160, 183, 206, 239, 255, 325, 367, 386, 425, 432, 503, 559, 606`. The native result exports the minimum and negative/zero counts; the retained independent evidence contains all 707 rational rows. This does not claim that 707 individual native slack values were exported.

The typed program SHA-256 was `d7d60b05caab605b7b4a979380e24d93bd9d2f0f99c8696566bd67c35e4b02e1`. Full-network reports matched the previous qualified actual reports except for the deliberately changed typed instruction trace.

The HTTP owner checks included:

- Authenticating the caller and retaining the same effect admission through execution and publication.
- Create-only intent and terminal artifacts, bounded artifact paging, complete artifact hashing, and immutable receipt reconciliation.
- Removing the original request after capture and restarting the server; the same owner received the original result without a second dispatch.
- Rejecting a different valid owner, missing authentication, disallowed Origin, and stdio calls without the authenticated owner authority.
- Rejecting malformed parameters before intent creation and persisting the wrong-operation rejection without native execution.

The private qualification credentials were excluded from the evidence package and their exact bytes were scanned across all included members. This is evidence for this isolated run, not a universal claim that arbitrary runtime logging can never expose secrets.

## Build gates and retained failures

The final source passed Rust 1.95.0 formatting, locked/offline checks and Clippy with and without default features, release builds, and these exact nextest summaries:

| Gate | Result |
| --- | --- |
| Native owner targeted tests | 25 passed; 2,678 skipped |
| Full default-feature suite | 2,659 passed; 44 skipped |
| Full no-default-feature suite | 2,618 passed; 32 skipped |
| Standalone native-core controls | 75 passed |

Two prior attempts remain in the evidence and are included in the cost accounting:

1. A compile failure from a local `digest` variable shadowing the digest function. The correction renamed the variable; the failed source and stderr were retained.
2. An existing effect-inventory test expected 55 tools after the new operation made the inventory 56. Exact tool-set and authority checks already passed; the correction updated that count. The original failed test and result were retained.

| Scope | Child CPU seconds | Wall seconds |
| --- | ---: | ---: |
| Standalone core gate | 40.372926 | 26.929122 |
| Retained Runtime attempt 1 | 114.386573 | 70.169079 |
| Retained Runtime attempt 2 | 1,904.559699 | 638.863982 |
| Final Runtime gates | 2,607.796230 | 1,347.914226 |
| Actual HTTP qualification, complete child tree | 1.255072 | 2.120346 |
| Archive verification, owner process | 2.885321 | 2.972996 |

The actual HTTP child-tree cost includes server startup and reaped workers. It is not an independently observed per-worker CPU allocation. Existing worker resource enforcement remained CPU 25 seconds, address space 768 MiB, descriptor limit 64, output/file limit 16 MiB, core limit zero, with an outer wall/cancel boundary. No cap was increased.

## Compatibility ledger and limits

The existing REA compatibility ledger was regenerated using its pinned repository generator. The generated file SHA-256 is `6850171b64700d9c908bf4886cc344842d693269717226ebe14d5e06d43d9ede`. Offline mapping projection passed; upstream raw references were not reverified in this step. All 229 REA tools remain open and none becomes qualified through this planner increment.

The implementation is a bounded conditional planning path. It does not establish exact affine feasibility for the observed proposal, authenticate scientific input truth, prove all-state nondecrease, generalize beyond supplied graphs, solve arbitrary neural-network nonconvex optimization, or authorize publication to a live model. The full transaction still independently enforces its selected strict-root or all-state rule. Production adoption remains disabled.
