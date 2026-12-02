# Native baseline-plus-z floor certificate

This change adds a read-only certificate compiler for a floor proposed as `L = V_KEEP + z`. The existing GPI compiler only accepts the pointwise maximum of two internally evaluated policies. That construction has a winning-policy witness by design; an arbitrary proposed bump does not. Reusing the old nonempty-mask assertion for a proposed bump would turn an unavailable certificate into an arithmetic failure or an unjustified impossibility claim.

The new operation accepts complete stored F64 bump words and a registered mask profile. It computes the baseline policy, baseline exact values, floor, all legal action values, and margins itself. It never accepts caller-supplied hidden states, values, margins, scores, or a teacher policy.

## Entry and ownership boundary

The native stdio/library request is `compile_neuron_charge244_bump_floor`. The request enum and native transaction dispatcher route it to the new compiler. The Runtime worker already delegates to this native dispatcher. The outer Runtime owner retains its existing report-schema whitelist: this new report is **not** an admitted owner/MCP result in this change. No owner, authorization, activation, publication, durable mutation, or live-selection code changes.

This qualification uses the source following PR292 at exact parent `376ca7eea1bbc83bc3c0849771b2a40913ee64f1`. It is a native profile, not a declaration that every Runtime route or all Hepta model formats are supported.

## Exact meaning

Let `K` be the baseline policy reconstructed from the complete admitted checkpoint and supplied X85. The original HNDAG policy bytes must match this native policy at every state. The existing exact kernel evaluates `V_K` once. For each supplied binary64 word `z(s)`, it constructs

`L(s) = V_K(s) + z(s)`.

All arithmetic uses the existing per-node integer scale `1074*(7-tick)`. Even a minimum positive subnormal bump at tick six is representable at this scale. The implementation calls the original `action_integer` routine for every legal action; it does not introduce a second Bellman arithmetic implementation or renormalize stored probabilities.

For a continuing action, the computed quantity is the exact stored-dyadic expression

`Q_L(s,a) = sum_e p_e * (L(after_e) - fee_e)`.

For a terminal action it is the supplied terminal payoff. The raw safe set contains precisely the legal actions with `Q_L(s,a) - L(s) >= 0`. Every value and margin is returned as a canonical signed odd hexadecimal coefficient and power-of-two exponent. Illegal action slots remain null.

### Why the certificate is sufficient

Choose any action from each nonempty returned safe set. At terminal nodes its value is at least L. At a continuing node, assume the successor values are at least their floors. Admitted edge coefficients are nonnegative, so replacing every successor floor by the selected policy value cannot lower the action value. Thus `V_policy(s) >= Q_L(s,a) >= L(s)`. Reverse topological induction covers every supplied node, including unreachable or disconnected nodes. Since z is nonnegative, this policy also meets every baseline value.

This argument does not require the stored edge masses to be exactly one; it uses their nonnegativity and the exact admitted stored coefficients. The graph parser separately enforces its existing mass tolerance, edge order, one-tick acyclicity, legal masks, payoff, and fee bounds.

### Fixed B and shared Q scope

The raw safe masks are computed first. The adapter then intersects them with all legal Q actions 1, 2, and 3 plus **exactly** the native first-index terminal winner among STOP/PUT/CALL. B49 must be bit-identical to the original anchor, including signed zero; the baseline complete trunk is fixed for this certificate and reported by a full W1+b1 word hash. No extra STOP action is inserted when a different terminal wins.

This cover contains every action that a finite admitted Q head could select with that fixed H and B. Its independent statewise choices are an upper envelope: an abstract witness does not prove that a single shared Q147 matrix, a linear score ordering, or the original half-norm budget realizes those choices. The response keeps `shared_q147_realizability_proved=false` and `candidate_quality_verified=false`.

An empty raw mask or empty intersection returns `UNAVAILABLE_IN_THIS_SUFFICIENT_ACTION_FAMILY`. It never returns a full value-floor or all-weight no-go. A dedicated test exhibits an empty local safe set while another complete policy still exceeds the floor through larger successor improvements. A second test has a nonempty raw safe set entirely removed by the fixed-B cover.

### Whole-policy acceptance does not authorize arbitrary mid-episode switching

Two complete policies can each meet KEEP's values at every state while an episode that switches between their actions loses value. The existing qualified test `empty_local_safe_mask_is_not_a_no_go_for_the_complete_value_floor` supplies a concrete graph: KEEP takes a root terminal payoff of 1/4 and then STOP at a separate successor; another policy takes WAIT with fee 1/8 and then CALL for payoff 1. Their complete value vectors are [1/4, 0] and [7/8, 1]. Both dominate KEEP. Taking the second policy's WAIT and then switching to KEEP's STOP yields -1/8 at the root.

The counterexample uses fee 1/8, which is inside this native graph's strict fee < 1/4 admission bound. Its values follow directly from the already-qualified stored test graph; no new actual-model or graph execution is introduced for this documentation.

There are distinct safe composition contracts:

- Commit one completely verified policy for the whole episode.
- Permit updates only through an all-state nondecreasing chain against the **current** parent, with compare-and-swap identities and the same graph/value semantics; a comparison only against an older KEEP is insufficient.
- Keep one common certified floor and permit each executed action only when its own Q_L is at least L. Reverse induction then remains valid under state- or history-dependent selection among those safe actions.

This compiler provides data for the third contract. It does not install an episode controller, enforce a parent compare-and-swap chain, or authorize a caller to switch actions without checking the common-floor masks. A whole-policy transaction receipt alone does not establish this stronger per-action property.

### Units and numeric boundaries

- z has the same units as the supplied graph terminal payoffs and edge fees. Its upper bound of **4** is an interface constraint, not a theorem bounding model value.
- All z words must be finite and nonnegative. Positive and negative zero denote the same exact number, while their original bytes receive different z and request bindings. The original graph, X, and checkpoint bytes likewise stay bound.
- Floating hidden/head reconstruction retains the existing qualified separated reduction, compatible tanh/exp, first-index score tie rule, and before/after numeric-profile probes. Graph value arithmetic then uses exact integers.
- This profile is the stored binary64 six-tick acyclic graph. It does not import or qualify separate rounded Q32, exact ratio, transient reset contraction, reward/resource rate, or generic NDU-aggregator research profiles.
- Supplied X and graph content are integrity-bound. Feature construction, physical generator closure, and graph-generation provenance are not authenticated here.

## Request

```json
{
  "operation": "compile_neuron_charge244_bump_floor",
  "baseline": {"sha256": "<complete checkpoint SHA>", "bytes_hex": "<complete JSON bytes>"},
  "anchor": {"sha256": "<original anchor SHA>", "bytes_hex": "<complete JSON bytes>"},
  "evidence": {
    "graph_wire_hex": "<HNDAG001 with one baseline policy>",
    "graph_sha256": "<SHA>",
    "feature_f64_le_hex": "<complete X85 bytes>",
    "feature_sha256": "<SHA>",
    "state_ids": ["<one unique SHA per state>"],
    "state_order_sha256": "<framed state sequence SHA>",
    "numeric_profile_sha256": "<native profile binding>",
    "z_f64_le_hex": "<one original F64LE word per state>",
    "z_sha256": "<SHA of all z bytes>",
    "mask_profile": "fixed_b_whole_q_cover_v1",
    "feature_binding_sha256": "<framed combined binding>"
  }
}
```

Unknown fields and unregistered mask profiles fail closed. Full checkpoint admission, same protected family, fixed original B49, original-anchor budgets, complete unique state order, graph laws, all z words, and all finite bounded X85 words are checked. Invalid z, source identities, or mask declarations are rejected before hidden/head/DP evaluation. The adapter accepts at most 4,096 graph states; input and complete output remain bounded to 16 MiB. Oversized complete reports are rejected rather than truncated. The older 512-state GPI interface is unchanged.

### Framed binding order

The existing framed SHA encoding is: little-endian u64 domain byte length, domain bytes, little-endian u64 number of parts, then for each part its little-endian u64 length and exact bytes. These are distinct typed domains.

The numerical profile domain is `hepta.weight.native-bump-floor.numeric-profile.v1`, with five u64-LE parts: MXCSR control, separated product/add probe, fused probe, underflow probe, and tiny-add probe. These are checked against the executing native profile, not taken as evidence of a caller-selected arithmetic mode.

The combined domain is `hepta.weight.native-bump-floor.x85-models-z.v1`. Its thirteen parts, in order, are:

1. UTF-8 `hepta.renewal.bound-supplied-x85.native-hidden.v1`.
2. UTF-8 `hepta.renewal.sum49-separated.native-exp.first-index.v1`.
3. UTF-8 `hepta.renewal.exact-dyadic-baseline-plus-z.v1`.
4. UTF-8 `fixed_b_whole_q_cover_v1`.
5. Baseline checkpoint SHA as lowercase ASCII.
6. Original-anchor checkpoint SHA as lowercase ASCII.
7. Baseline protected-semantics SHA as lowercase ASCII.
8. Graph SHA as lowercase ASCII.
9. Ordered state-sequence SHA as lowercase ASCII.
10. X85 SHA as lowercase ASCII.
11. Original z-byte SHA as lowercase ASCII.
12. Numerical-profile SHA as lowercase ASCII.
13. State count as u64-LE.

The ordered state-sequence uses the existing `hepta.weight.state-sequence.v1` domain and the ordered lowercase SHA strings as individual parts. The native stdio response also binds the complete request, named source manifest, and complete canonical result payload.

## Qualification

The frozen plan precedes source compilation and actual execution. The qualified native workspace passes **131 tests** in both feature configurations, both Clippy configurations with warnings denied, and a locked offline release build on AI395. Sixteen new controls cover positive bumps, signed zeros, minimum subnormals and their products, unchanged stored mass, full state retention, illegal source/graph/policy inputs, bounds, fixed-B ties, and both empty-set counterexamples. All old tests remain in the run.

The actual qualification uses the already-consumed original IID_000 graph: **803 states and 858 edges**. It is not new holdout evidence. An independent Python Fraction implementation evaluates the baseline once and computes all original action advantages. In original HNDAG topological order it selects the first state with a positive fixed-B-cover advantage and the lowest such action. It sets only that state's z to the binary64 floor of half the exact advantage. Zero or out-of-interface rounding would fail the qualification without selecting a replacement.

The frozen rule selected state index 1, action 2, and z word `3f715d4459ed6fe0`. Every fixed-B-safe row remained nonempty. The one native invocation then matched:

- **7,592** exact baseline/floor/action/margin scalars against independent Fraction results;
- all 803 original hidden rows, **314,776 bytes**, byte for byte;
- the retained original KEEP logits/scores trace, terminal winners, B49/trunk/head word identities;
- every legal, raw safe, fixed-B-cover and intersected mask, witness action, and complete source/input binding.

The response contains one hidden reconstruction, one full head reconstruction, one exact policy evaluation, 803 exact bump additions, 2,993 legal action rows and 858 edge terms in the safe-action sweep. It performs zero edits, candidate materializations, gradients, optimizer steps, or new-world generations.

Nine negative controls reject unknown caller intermediates, a wrong checkpoint SHA, a wrong z SHA, an incomplete z vector, a negative word, NaN, the next word above four, an unregistered mask profile, and an illegal graph-mask bit. Their identified error branches precede hidden/head/DP in the frozen code; rejection reports do not invent work counters.

### Cost and identities

| Measurement | CPU seconds | Wall seconds |
| --- | ---: | ---: |
| Complete 803-state native invocation, including process/stdin/parse/serialization | 0.041656 | 0.042654006 |
| All ten native invocations, nested in the harness total | 0.160634 | See individual receipts |
| Complete qualification Python process, including startup, comparisons and evidence writes | 0.336132 | 0.962989897 |
| Independent Fraction preparation on restored local originals, no neural calls | 0.181049365 | 0.181072030 |
| Offline native workspace formatting/build/tests/Clippy/release | 84.047725 | 87.304794610 |

The top-level build + reference + complete qualification cost is **84.564906365 CPU seconds**. Child timings are not added again. Input archive creation, complete evidence archive creation, transfer/RPC costs, and CI are separately recorded or explicitly unmeasured. An upload Broken pipe was resolved by replaying the same original chunk at the same upload ID and offset; no scientific execution was relaunched. The source transfer reused the existing pinned native package and this agent's own Cargo cache, and did not rebuild the complete Runtime.

| Identity | SHA-256 |
| --- | --- |
| Native named source manifest | `4ba03981a7d65c50e2b2c0c4e04d7b52157a83e1e3a5be4dcb7bb9971aec6ecd` |
| Qualified native executable | `a2fa648b368a3a91e0ae4c04d4f44a6d2a1f70ab3b64c2d1ccccf9ce1e6e8cf2` |
| Complete actual request | `9b4afe9a190f10403edf39bd32b87c02835a8755fdeb9602254ebade46e70b48` |
| Independent exact reference | `163662437b3e04b161c7a88bcfa4f49e05b5728ec725a2bb7b9f04b88546e3c4` |
| Complete native response | `060675982bd68519a6f9df9387fb362e9fd0f753708d7efae5c006561d62a09e` |
| Actual qualification protocol | `82f29b36f12f71d861589f0c42b20d287e02be4ad919ea6dca5787046e7bd3c2` |

## Evidence and replay

This directory contains the public frozen plan, source manifest, scripts, aggregate results, exact input/output pins, cost ledger and test logs. Private checkpoint bytes, complete graphs, feature/hidden arrays and complete action traces are retained separately. The 141-member complete private evidence archive is 1,494,708 bytes with SHA-256 `35a88a38d9cacb1eba4e374bbed63a6f5e9b54af86396ece309614ff577f75fa`. Archive and compressed-response creation consumed 3.67747638 CPU seconds separately from qualification. No private payload is published in this PR. The public replay scripts require those exact privately authorized pinned originals; they do not generate substitute worlds or weights. `ACTUAL_PROTOCOL_v1.json` binds the frozen native binary and inputs. `prepare_reference_v1.py` contains the separate Fraction implementation and deterministic bump rule; `qualify_actual_v1.py` performs the canonical, typed comparisons and prevents a second execution in an existing result directory.

## Composed ACT source identity

This stacked change adds exports to the shared exact-core library and refreshes the native manifest. The ACT profile's dependency identity record is correspondingly refreshed, with its prior manifest retained. Its proof/input/math source is unchanged. The existing actual 42-row ACT evidence remains evidence for the original PR292 binary and manifest; it is not relabeled as a new run of the composed tree. The dedicated ACT CI workflow continues to qualify the composed source's unit tests, Clippy and release build.

## Remaining capabilities

The compiler makes a proposed sufficient floor reviewable without training. It does not find the best z, construct a shared Q147 weight solution, establish that solution's numerical score margins, evaluate its end-to-end return, publish a model, or route this new report through the existing owner whitelist. Those remain separate planning, realization, transaction verification, and owner-admission obligations.
