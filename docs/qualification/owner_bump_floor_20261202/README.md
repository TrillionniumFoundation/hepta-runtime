# Owner admission for native baseline-plus-z certificates

This packet qualifies the owner-side consistency and request-binding checks for
`hepta.weight.native-bump-floor-certificate.v1`. It is stacked on native floor
PR294, exact head `ae87d4445cab7c796acf0fc20c7d8171fd392301`.

The shipping source now routes this schema through the existing authenticated
`weight_program_execute` flow. The addition reuses the existing captured input,
durable intent barrier, isolated worker transport, immutable terminal receipt,
query and bounded artifact-read paths. It does not add an MCP tool, a candidate
submission operation, a production pointer permission, or an activation path.
Every accepted floor report is `COMPLETED_CERTIFICATE`, has
`program_accepted=false`, and produces no final checkpoint artifact.

The actual qualification below exercised byte-identical extracted shipping
owner functions using a synthetic outer worker frame. It did **not** run the
whole Runtime, real authentication, worker seccomp, or durable owner storage.
One new async owner/storage integration test is included for full Runtime CI.
The deployed MCP catalogue was not changed; no shared service was restarted.

## New checks

The new checker is independent of the older GPI controller validator. GPI's
512-state limit, always-nonempty masks and winning-policy teacher do not apply
here. The new profile accepts 1 through 4,096 complete states and deliberately
allows empty raw-safe or fixed-B-safe rows.

The owner verifies the following before retaining a successful certificate:

- The complete outer reply commitment, original receipt/request identity,
  compiled native source manifest, named owner/worker sources, reported resource
  limits and existing authority restrictions.
- An exact 70-field native report shape. Five optional standalone-CLI commitment
  fields must either all be absent or all be present and correct. This permits
  the retained original CLI response to be checked without rewriting it. Teacher,
  candidate, program and final-checkpoint fields are rejected, including nulls.
- All normative profile and scope strings. Unsupported claims of global weight
  infeasibility, model quality, authenticated feature origin, proved graph law,
  production eligibility, publication or rollback are rejected.
- Unique complete state IDs, their ordered commitment, complete H49 byte extent
  and hash, finite bounded hidden words, and an exact final bias word of one in
  every row. The graph, X85, state order, numerical profile, original z words,
  baseline checkpoint, original norm anchor and combined 13-part commitment
  remain separately bound.
- The native round-to-nearest/gradual-underflow profile and all four primitive
  probes. Terminal scores are compared by their finite IEEE word ordering, with
  positive and negative zero treated as equal, retaining the native first-index
  tie rule independently of the owner's floating-point environment.
- Exact `L - V_baseline = z` and `Q_L - L = reported_margin` for every legal row.
  The owner reuses the native checked 8,192-bit integer kernel; it does not
  subtract floats, use a tolerance or introduce a new bigint dependency.
- Raw-safe masks reconstructed from exact margin signs, followed by the exact
  intersection with legal Q1..3 plus the native terminal winner. Complete empty
  index lists, the availability status, null witnesses on empty rows and the
  first permitted witness on nonempty rows are recomputed.
- The counts of states, selected rows, legal action rows, bump additions and
  declared zero-work categories. Edge counts remain within the admitted graph
  bounds. These are the native report's historical counts, not new replay work.
- The actual captured request, using the existing duplicate-rejecting typed
  request parser. Original checkpoint bytes are rehashed separately for baseline
  and original anchor. Raw graph, X85 and z are rehashed; their report fields,
  state identities, profile and combined commitment must equal the original
  request. A self-consistently rehashed report cannot substitute another parent,
  anchor, graph or z.

The z bound of four is an **interface constraint**, not a proved value bound.
Signed zeros are both exact zero in arithmetic, while their original bytes keep
distinct commitments. Empty safe sets mean only
`UNAVAILABLE_IN_THIS_SUFFICIENT_ACTION_FAMILY`. They do not establish a whole
value-floor-family impossibility or a no-go result over all weights. Nonempty
sets establish an abstract sufficient action witness; they do not prove shared
Q147 realizability or satisfaction of a parameter budget by a future edit.

### Arithmetic extent

The stored six-tick graph uses the original per-row scale `1074 * (7 - tick)`.
For owner consistency checks, each canonical dyadic scalar is lifted exactly to
the common scale 7,518. Hexadecimal coefficients are reconstructed in checked
integer chunks. Exponents outside this profile or integers overflowing the
existing 8,192-bit kernel reject. Admitted terminal magnitudes, nonnegative near
unit transition masses, fees and the bounded z interface fit comfortably below
the conservative upper exponent bound. No probabilities are renormalized.

The minimum-subnormal bit pattern is decoded by `exact::scaled` to obtain
integer one. That function extracts IEEE bits; this uses no subnormal
floating-point arithmetic and introduces no FTZ-dependent result.

### What the owner does not independently establish

The new checker is a consistency boundary around a pinned native worker, not a
second graph evaluator. It does not reconstruct all values from graph edges,
rerun hidden/readout inference, recompute model norm budgets, or prove that a
market-state generator represents reality. The known native worker still owns
full checkpoint/graph admission, forward computation, budget computation and
exact DP. The owner now explicitly reports
`owner_independently_recomputed_graph_dp=false` and
`owner_exact_bump_and_margin_relations_checked=true`.

Byte identity establishes that the same supplied graph and features were used.
It does not authenticate the graph/X85 producer, prove the physical law, justify
First-Passage/Reset semantics, or establish the feature representation's
sufficiency. Both provenance flags remain false. A future producer receipt must
separate those claims instead of changing them merely because hashes agree.

Whole-policy transaction acceptance also does not permit arbitrary switching
between individually acceptable policies during an episode. Use a fixed episode
policy, an all-state nondecreasing chain against the current parent on the same
graph, or action selection against one common certified floor. The earlier
native floor packet includes the explicit switching counterexample. This owner
bridge performs no policy switching or candidate acceptance.

## Qualification and evidence

The retained original response is the same 803-state, 858-edge IID_000 floor
certificate used in PR294. It was not a new world, edited model or model-quality
experiment. The positive case read the original complete response bytes and
original request directly; both complete SHA-256 values were checked before
constructing the synthetic outer frame.

| Identity | SHA-256 |
| --- | --- |
| Original native request | `9b4afe9a190f10403edf39bd32b87c02835a8755fdeb9602254ebade46e70b48` |
| Original native response | `060675982bd68519a6f9df9387fb362e9fd0f753708d7efae5c006561d62a09e` |
| Original native executable, not rerun here | `a2fa648b368a3a91e0ae4c04d4f44a6d2a1f70ab3b64c2d1ccccf9ce1e6e8cf2` |
| Unchanged native source manifest | `4ba03981a7d65c50e2b2c0c4e04d7b52157a83e1e3a5be4dcb7bb9971aec6ecd` |
| New owner checker source | `0cfb20d5e8f80728b8f1358795d5264b15866f6ca2277521bd8efe9f8ee02661` |
| Owner replay executable | `103aea659a528ee1691d173ea73e39b77c6490651a6aa3ffef6844c33053757d` |
| Frozen owner source record | `63d9049019c82ad154d139009353f9a1551b43fab8a31862b3af0f3fd06a30bb` |
| Frozen replay protocol | `8a6d028be78ed2c76da9654bc6e50fcdf2eebde2e24003f4660afdd92803053c` |
| Aggregate replay results | `382d6e3da58174b62d405ceb948752361cc0f5af62babddb6b2c87b33afb0de1` |

Ten new synchronous sibling tests passed in both feature configurations. They
include the 4,096-state boundary, valid unavailable certificates, signed-zero
binding, exact subtraction, source/profile restrictions, no-teacher shape and
request detachment. Both Clippy configurations with warnings denied and the
locked offline release build passed. The public extraction record identifies
all exact source ranges and hashes; it explicitly excludes the one async durable
query/read test from this small harness. Full-server CI owns that integration
check and all existing owner tests.

The positive 803-state captured response passed. Nineteen controls were rejected
at the frozen expected boundary: forged no-go scope, wrong empty coverage,
incorrect z arithmetic, a self-consistently rehashed signed-zero z detached from
the original request, false QL-L margin, teacher injection, short H, state-limit
violation, wrong numerical control, wrong native source pin, a partial CLI
commitment, wrong terminal tie winner, wrong witness, wrong raw-safe mask,
detached graph, detached original anchor, detached baseline, input teacher and
changed checkpoint payload. Mutation commitments were recomputed so these checks
were not merely failures of the outer digest.

The synthetic outer frame supplies guard and owner metadata solely to exercise
the real pure controller functions. Its presence is **not evidence that auth,
seccomp, worker dispatch, durable storage or production execution occurred**.
The new owner bridge and replay executable have their own identities; they do
not replace or relabel the original native floor binary or the prior 42-row ACT
qualification.

## Cost

| Measured scope | CPU seconds | Wall seconds |
| --- | ---: | ---: |
| Owner-only format, extraction, tests, Clippy and release | 33.857923 | 43.286658932 |
| One complete positive 803-state owner replay | 0.030519 | 0.064004495 |
| All 20 owner child processes | 0.485980 | See per-case records |
| Complete replay Python process, including all children and evidence writes | 0.870590 | 1.231524406 |
| Top-level build plus complete replay process | **34.728513** | Separate serial operations |

Per-case and per-phase costs are nested; do not add them again to their enclosing
totals. Transfer, archival compression and hosted CI are separate. The original
native floor invocation used 0.041656 CPU seconds in its earlier qualification;
it was not executed again or added to this run's cost. The new 0.030519-second
owner check is real verification overhead, not a claimed model speedup. A complete
native-plus-owner production transaction was not benchmarked here.

No new hidden or head forwards, DP evaluations, gradient steps, optimizers,
worlds, live model writes or services were involved in this replay.

## Reproduction

Use the exact stacked source and Rust 1.95.0. In an isolated copy, run
`prepare_harness.py ROOT` to create a small standalone Cargo harness. It extracts
selected shipping functions and the ten synchronous tests without editing their
bodies, and records both source and extracted-segment hashes. The optional
`--native-root` permits read-only reuse of an already qualified native source
copy only after checking every file against its source manifest. The generated
lockfile preserves all native dependency checksums and adds only the local
qualification package.

Build with locked offline tests and Clippy in both feature modes, then release.
The actual `build_v1.py`, build logs, original frozen plan, extraction record and
source record preserve the commands used here. The complete runtime workspace
is not substituted by this small harness.

With authorized access to the pinned private original request/response and the
recorded replay executable, `qualify_captured_v1.py` executes the frozen one
positive and nineteen negative cases. The recorded protocol identifies the
original location; a replay elsewhere must preserve payload and source pins and
record its own location, output hashes and costs. Do not mislabel a new build or
replay as the original executable or original result.

Only source, protocols, aggregate results, costs, source/payload pins and bounded
build logs are in this public packet. Complete checkpoints, graph/feature arrays,
complete native replies and mutated private controls remain in the separately
pinned private evidence archive.

The private evidence archive contains 110 members, 1,590,856 bytes, SHA-256 `79bf0613ed687fa27d127c66c2303c280141a43b380894d640aa01e478f768dc`. Archival compression used 0.607232516 CPU seconds, separately from the qualification total. A first create-only upload to a not-yet-created parent directory failed before writing; the archived tool ledger preserves that error and the successful distinct-path upload. No ambiguous scientific execution was repeated.
