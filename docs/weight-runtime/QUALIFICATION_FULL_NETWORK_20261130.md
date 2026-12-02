# Native full-network 244-coordinate family qualification

This extension removes the externally supplied hidden-state assumption from the earlier fixed-hidden head editor. It admits the complete original Hepta Neuron JSON model, applies one owned in-memory program to the 48 charge-column parameters and 196 readout parameters, recomputes both original and candidate hidden states in Rust, derives each policy internally, and evaluates both policies with the exact dyadic DAG kernel.

## Editing and protection contract

The new request routes are `inspect_neuron_charge244` and `transact_neuron_charge244`; the earlier F32 and fixed-hidden routes keep their existing contracts. The original 48-by-85 W1 column 3 is exposed as a separate 48-by-1 owned parameter view. The 4-by-49 readout view contains all 196 W2 and bias words.

Only those 244 locations may change. The other 4,080 network words and every other JSON number, string, type, array shape, object member, physical table, coordinate and metadata field remain bound to the complete parent. The supplied original files contain 20,751 numeric leaves, of which 20,507 are protected. Candidate serialization is followed by readmission and word-level comparison. A rejected transaction returns the complete original parent bytes.

Two independent exact budgets apply relative to the separately admitted original anchor:

- Readout: `4 * sum((candidate_head - anchor_head)^2) <= sum(anchor_Q147^2)`.
- Structure: `sum((candidate_charge - anchor_charge)^2) <= sum(anchor_charge^2)`.

All stored F64 words are interpreted exactly as dyadic rationals. There is no rounded square root and no re-centering at an intermediate candidate. The structure edit is accounted for separately; it is not represented as a free edit inside the original readout ball.

## Native verification

The request carries the complete supplied X85/state/graph evidence, not H49 or a candidate policy. The feature commitment length-frames the full parent and anchor hashes, protected-model identity, graph, state order, X85 bytes and state count.

The hidden computation preserves the previously qualified 85-product/8-lane reduction/bias order and compatible tanh implementation. The existing readout, compatible sigmoid and legal-action tie rule then derive both policies. The original computed policy must match the policy bound into the admitted graph. Both complete exact value vectors are bound by state index, state identity and canonical signed-odd-hex dyadic values.

Strict root improvement and all-state nondecrease are distinct gates. If the owner requires all-state nondecrease, any negative state rejects the transaction. A canonical +0 charge column establishes conditional invariance to finite bounded X3 with the other 84 features fixed under this arithmetic profile; it does not establish that real wealth, risk or arbitrary NDU state may discard costs.

## Original GEN checkpoint qualification

One frozen qualification used the complete original 32 graphs for each of two model fits: 64 graphs and 26,404 states. The parent was ORIGINAL_KEEP, not the previously preprocessed ZERO_KEEP model. The candidate used the already frozen native B/Q readout and canonical zero charge column. No new world, optimizer, gradient, entropy or reference neural forward was generated.

| Fit | Graphs | Strict root acceptance | Flat root, original bytes restored | Negative states versus original parent |
| --- | ---: | ---: | ---: | ---: |
| 11 | 32 | 28 | 4 | 1,048 |
| 23 | 32 | 31 | 1 | 1,023 |
| Total | 64 | 59 | 5 | 2,071 |

All 64 candidate root values equal the independently retained exact Bellman maximum. This is qualification on known development data, not prospective quality evidence. The 2,071 negative states prevent an all-state safety claim.

The execution made 4 native inspections and 64 native transactions, including 52,808 full hidden rows, 52,808 readout rows and 128 exact policy evaluations. Both complete H arrays, the candidate logit/score trace, both complete action arrays and exact value traces matched their immutable reference evidence. Parent logits were not independently compared word for word; the parent readout qualification covers actions and exact values.

| Fit | Head squared displacement | Head squared budget | Structure squared displacement and budget |
| --- | ---: | ---: | ---: |
| 11 | 0.22512691237357638 | 0.383809025076494 | 0.24692102320190326 |
| 23 | 0.1744697574739818 | 0.35329975231520727 | 0.39946567398056193 |

The table is a readable decimal summary; admission uses the exact stored-word sums. Complete child-tree cost, including Python startup/import and native children, was 7.818590 CPU seconds and 11.086386 wall seconds. Every native call also passed its measured 25 CPU-second and 60 wall-second qualification bounds.

## Evidence identities

- Core named-source commitment: `4a220ff444068594210bfed1e1b28b37ab5660f64a756115e0047e3c1a02cdba`.
- Standalone release ELF: `d1f313cdf713417e3abb61aa2e773386146d9aed221dfcc453269ee381fb47bc`.
- Original-64 protocol: `29926adc1f76ba09f30cdf63dd1446f701a02f1719c857e862a40fa97c17f62e`.
- Original-64 complete result: `2353a95dfd5f7f0cdb278c1b537a991e9b82d868360255323be5b9b9a6b6c0ca`.
- Complete outer-owner receipt: `afd7e5dc61b05166d1d1df4f4a1583425fd0b9d0f3adfe71f9e306ebf207f9b9`.

The named-source commitment is an explicit source subset, not a complete compiler/dependency execution closure. Private checkpoint bytes, feature arrays, graph evidence and host paths are not included in this public source report.

## Repository and controller qualification

At the frozen source, Rust 1.95.0 and cargo-nextest 0.9.137 passed formatting, locked offline check and clippy for all targets with both all features and no default features, all 20 targeted native-owner checks, 2,654 all-feature tests (44 skipped), 2,613 no-default-feature tests (32 skipped), and the release build. The standalone native core also passed all 56 of its tests. No gate was retried on an unchanged failed source.

The complete Runtime gate result is `c85b9f02e7fb3911caa7ee86ab9fdbf61218e8894b834ade3f567988124deb80`; its full frozen source inventory is `df0f5f831a67757669adfca6c542d409cfe819ae5ef61c44774e85acfdee3acf`. The 25,159,496-byte Runtime ELF is `3caeaafd742ad99ae4859d79d7a3bd4db01c70ea010e874f2cb8832ccf638f87`. Complete build/test child cost was 4,133.175748 CPU seconds and 1,676.818988 wall seconds, separate from the actual model-call cost above.

The actual authenticated HTTP MCP controller then executed two fixed known-GEN requests: fit 11 world 4 was accepted, and world 62 was rejected for flat root value and restored the original complete file. This made another 2,184 hidden rows, 2,184 readout rows and 4 exact policy evaluations. A manufactured invalid input produced a third durable rejection receipt without a model call.

The complete worker reports and final files matched the qualified standalone results through bounded, fully hashed artifact pages. Captured inputs could be removed without causing a repeated identity to re-execute. A clean restart preserved the same owner's receipts; a different authenticated owner, missing token, Origin header and stdio without verified authority were refused. Actual private token bytes were checked against the retained non-credential evidence. No mid-kernel crash was induced: cancellation/lease ordering retains its source and targeted-test evidence, not a fabricated crash qualification.

HTTP protocol: `b682d598fe189a1bcb0ada83f10c185674dfc07135acf865466d76de732001c9`; result: `7ba23eefcd94364cc720dc01f60d526b4f4efcd05699f3f6f999bcf2bda2fd58`; complete outer-owner receipt: `d32800ce381bff2257d5705d23b884e31d9bcd55f2ca3f6676a8ea8135f2775b`. Complete child cost was 0.871299 CPU seconds and 1.669842 wall seconds.

The public source increment preserves the qualified implementation bytes. Publication adds this report and refreshes the retained REA inventory's two changed source entries with the unchanged consumer. Its `check-mapping` and all 362 evidence-consumer tests passed. Catalog snapshots and every REA tool's behavioral status remain unchanged: 229 open and zero qualified. This is a current source inventory refresh, not a new raw-package authentication or a claim of complete REA compatibility. The generated ledger SHA256 is `95bb0c28dad63a4d1daa8bc8466f361541fd01d3ba28c2c674bcf06998f8701d`.

## Limits

The supplied X85 and physical/state evidence remain external scientific premises. The original model and anchor hashes prove identity, not that an owner has scientifically justified that anchor or those features. Root optimality applies to these admitted finite graphs. This work neither changes production checkpoints nor authorizes live use. The actual pocket4 ACT/ESCALATE adapter and ScaleNet are different models and are not improved by this Hepta Neuron qualification.
