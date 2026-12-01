# Combined v2 source-graph qualification — DRAFT, no original execution

This is a new, independent five-graph diagnostic. It calls the actual Runtime
`complete_graph::generate_until` through the exact-envelope crate with
`FusedTanhExp235V2`. It does not recreate the encoder, readout, law, transitions,
or terminal arithmetic in its observer. The dependency is the explicitly
versioned combined profile, including the already qualified table/FMA tanh and
the qualified exp235 terminal trace. No Runtime service is replaced.

The original parents and GEN ordinal zero are fixed in this order:

| Fit | Original world | Complete states |
| --- | --- | --- |
| 11 | 62 | 437 |
| 23 | 50 | 324 |
| 37 | 16 | 817 |
| 53 | 48 | 306 |
| 71 | 59 | 273 |

The expected total is 2,157 states. A successful new run would perform five
native graph generations, 2,157 native H49 readouts, 2,157 native four-row head
readouts and 2,157 latent-law terminal evaluations. It would call the original
tanh evaluator 103,536 times; that evaluator still performs both its 16 fused
steps and its retained 16 unfused diagnostic steps. The observer neither
optimizes nor changes a weight. It calls no graph-value or exact-envelope DP.
Python performs no H, head, exp-vector, graph or DP calculation.

## Frozen input and reference barrier

`INPUT_BINDINGS.json` contains only whole-file and member commitments, source
relative paths, dimensions and fixed case identities. It contains no weights
or private operations path. The actual study protocol embeds these commitments.
The complete original protocol, all five original model gzips and all five
original graph gzips are authenticated before the sole native process starts.
Each bounded model decompression must equal the old FMA request's complete
checkpoint JSON bytes. Each public-law JSON is bound to that request and the
complete original graph. A complete 196-word head identity is checked again in
the returned graph. H, logits, transitions, values and certificates are not
accepted as inputs to the native graph constructor.

The first reference is the original FMA archive, 2,140,389 bytes with SHA256
`f258a51bddedc4fc4083261e4236edd3e454fcf1d191a01ee0ff8e893182085a`.
All 38 members are checked. Its prior complete H49 and raw4 parity records must
cover every fixed state and word. Its old six-score mismatch census remains
8/18/28/14/6, and its historical strict result remains 0/5.

The second reference is the completed PR260 retained2157 archive, 1,951,036
bytes with SHA256
`b30cd2808d4cc28f169eb4113904d43af852939311200b083c006dcf5e380167`.
All 155 members, including its 154 data members and manifest, are checked.
The independent owner-final and actual external wait4 exit records are also
whole-file commitments. The saved trace19 words must equal the complete saved
native trace frame; their first four words must equal the original retained
raw4, and their last six words must have the original Python and Bank score
hashes. None of these references is recomputed or selected after an outcome.

## Actual observation and comparison

The native input contains exactly five original checkpoint/public-law string
pairs, their hashes, the explicit combined profile, expected source hashes and
the fixed case identities. The Rust process authenticates all five string
pairs before its first generation. It observes the v2 node's
`raw4_f64_le_words` directly and verifies the graph's own content hash.
The raw4 values were computed by the original head call; no inverse sigmoid
or additional head call is used. All integer words remain u64 in Rust and
arbitrary-precision integers in Python. They never pass through V8 JSON numbers.

The framed stdout is a private regular file. Every complete graph return is
written and fsynced before its expected row/profile checks. On a graph error,
previous complete frames remain; the unreturned graph's internal work is
explicitly unknown. On a mode check failure after return, the returned graph
still precedes the refusal. Incomplete frame tails remain in the original raw
stdout and are identified without being joined to a later retry.

The comparator matches complete eleven-field state words, not row indices.
It checks the complete state set, initial state, 105,693 H words, 8,628 raw4
words, 12,942 six-score words, complete legal masks, all three terminal payoff
words, canonical smallest-index argmax, and all legal positive-probability
edges including stored probabilities, fees, target state words and within-action
order. It checks against the original source graph and the old FMA graph.
Zero-probability edges remain omitted by the original constructor contract.
No policy/value DP is run to replace a failed word comparison.

## Owner, budgets, and failure retention

The already qualified P_ALL supervisor is copied byte-for-byte at SHA256
`1d7f22368b547c8bdf573502e53c019b8f64453de64394904d87de87dbfd9e1a`.
It is not the old proc-children helper. Only ECHILD proves no live descendants.
The supervisor keeps the leader unreaped while sending group signals and never
sends a group signal after reaping that leader. The native helper retains its
known-child/pidfd lifecycle and receives a new, explicitly larger resource
profile; its old resource qualification is not represented as this profile's
qualification.

| Layer | Fixed limits |
| --- | --- |
| Complete owner | 60 actual CPU seconds, 120 wall seconds |
| Supervisor science / cleanup | 100 / 5 wall seconds |
| Python science entry | CPU soft/hard 60/65, 1 GiB AS, 32 MiB FSIZE, 85 wall gate |
| Python scientific body | cumulative self+waited-child CPU 60, wall 80 |
| Sole native process | CPU soft/hard 35/40, 512 MiB AS, 16 MiB FSIZE, wall 40 + cleanup 5 |
| Native aggregate generation | shared 38-second deadline; each original graph also retains its 30-second cap |
| Evidence | one 32 MiB uncompressed inventory, one 33 MiB ZIP, at most 128 files |
| Pre-launch disk reserve | 96 MiB |

The native launch requires at least 45 seconds of the body window remaining.
The final whole-owner cost includes both parent work and complete terminal
wait4 group CPU, including the native process already waited by science. Inner
and outer CPU values are nested observations, not additive totals. The owner
checks archive CRC/SHA and identical original file bytes within the whole
budget. No directory traversal or archive is attempted while writer cleanup is
uncertain. The external terminal wait4 receipt is required in addition to the
owner-final Boolean and complete archive.

Every input, source or capsule failure occurs after a persisted claim and event
prefix when the scientific entry has started. Native process failures retain
raw stdout/stderr and all complete returned frame metadata. Missing wait4 or
graph-return evidence is unknown, not zero. Any failure consumes this study's
single identity; there is no automatic retry or case replacement.

## Remaining gates

The current protocol is DRAFT and refuses execution. It still requires the
final formatted combined-profile commit, a complete official build/source
manifest, the exact ELF and toolchain identity, narrow new owner controls,
independent source review, current capsule check, and a final immutable request.
The proposed two new owner controls cover the changed limits and complete vs
partial frame retention on a normal real short child, plus timeout of a leader
with an owned descendant. They run no private checkpoint or numerical kernel.
They are not a claim that the five new generated graphs have passed.

A future all-word pass would qualify only this new combined-profile generation
of these five fixed graphs. It would not change either historical 0/5 record,
prove arbitrary checkpoint/NumPy dispatch parity, execute a new registered
transaction, measure quality, or authorize adoption. The earlier PR242 and
Kaggle437 UNKNOWN identities are untouched. Current fresh-quality evidence is
not replaced by numerical parity.
