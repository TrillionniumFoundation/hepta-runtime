# Native cost-only NDU guard: declared implementation and qualification scope

Base: Runtime draft PR390, exact commit 2b2e3560d425b4154a4732079caf306d2380bb1f. The original fixed-reference linear profile and all historical scientific records remain unchanged. New source and qualification have a separate identity.

## Fixed objective

The new profile is `hepta.joint-renewal.fit53-fixed-reference-cost-only-ndu-guard.v1`. Its policy encoders remain checkpoint-local. Environment transitions and endpoints use only the previously qualified historical packet SHA256 776d8403bf00e8ed36c9b9d64a4826818e8f37c455b6f364b40ecdc87edcb6b7. This is the row-normalized stored historical law with the fixed TRAIN-calibrated decoder, not population or market truth.

Let S=2^32. Discount is exactly S; bounds are [-S,S]; each actual native F64 edge fee is independently converted by exact RN-even(S*f), with 0<=fee<=1 and 0<=q<=S. Terminal realized outcomes are {-S,0,S}. Future utility is max(-S,terminal-sum(q)), never clipping a posterior mean before resolving terminal outcomes. Native graph tick strictly increases to at most six. This is the specific cost-only identity proved and checked against the original native NDU library; it does not run or claim general production NDU.

## Complete domain and proof

Generate the full causal graph internally using the existing fixed-reference builder. From every original state (s,0), take closure under every legal continuation edge (s,C)->(s',C+q). Retain distinct cumulative costs; no dropping, coarsening or root-only coverage. Reject beyond 65,536 augmented states per world or 131,072 per request; keep the existing 20,000 native states/world and 30-second shared proof deadline. Costs use checked u64 and are bounded by 6*S. No stochastic sampling, fitting, new model candidate or world draw.

Use the existing num-bigint dependency for canonical bounded exact dyadic arithmetic. Every branch interval must intersect [0,1] and have a nonempty box/simplex intersection. Exact greedy linear extrema use a shared probability row. Compare independent fixed-policy values and coupled Delta: identical continuations share probabilities; terminal actions share the same endpoint distribution; unrelated actions use independent subtraction. Intersect enclosures without epsilon or nonnegative clamping. Compare all augmented states, not only zero-cost or roots. Acceptance additionally requires strict declared mean-net gain; declared edit cost is external to the clipped objective and not calibrated. Report roots, zero-cost versus augmented sign counts, first refusal, complete deterministic graph/domain/value digests and objective identity.

## Native owner

Reuse the existing descriptor-pinned source/artifact/inverse owner and retained permit/effect fence/private journal from PR390. New profile and exact implementation identity bind the entire request and journal. Actual owner bytes must match the candidate before computation. Both accepted and rejected isolated candidates are fully inversed; caller cancellation does not release native ownership. No new store, active-pointer write or production adoption.

## Required qualification

1. Exact arithmetic/quantization/simplex controls, terminal distribution-before-clip counterexample, all-state/all-cost closure controls, expired deadline and resource-cap refusal. Existing linear reference tests stay in the subset.
2. Small standalone crate containing exact production source, locked Rust1.95.0, nextest0.9.137, Clippy. CPU1, at most 2GiB, bounded build; no GPU.
3. Execute frozen old two-world true-trained/combined/derived variants and the previously selected first sealed fresh64 pair. Reuse complete frozen input bytes; no fresh draw, candidate selection or fit. An independent Fraction implementation checks canonical graph, fee words, closure, all value/delta digests and predicates, including known old same-law counterexamples separately when their actual inputs are available. Never reinterpret old same-law numeric results as new reference-law values.
4. Full owner qualification on an isolated full Runtime CLI, reusing prior build caches but recording new source/binary identities and low-memory profile. Actual stdio checks semantic acceptance/refusal, complete inverse, wrong profile/reference and completion replay. Relevant existing crash/cancellation custody tests remain applicable to the shared owner, with an NDU profile binding regression.
5. Preserve all failures and unknown infrastructure states. Publish a separate stacked draft, never merge or update installed services.
