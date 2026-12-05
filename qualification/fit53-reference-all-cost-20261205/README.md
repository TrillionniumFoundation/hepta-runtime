# All-cost fixed-reference NDU qualification

The sole previously selected joint91 checkpoint **fails** the stronger all-cost
condition. All 64 original TRAIN schedules were retained. The new native proof
and its independent Fraction checker found **229 strictly negative common knots
in 35 worlds**, despite a positive root mean at zero extra accumulated cost.
This is a qualification failure of that fixed candidate, not a solver crash or
an inference about market performance.

## Exactly which claim changes

The preceding cost-only profile checked the finite closure generated from every
native `(state, C=0)` under every legal edge. Its 199,931 contexts remain a valid
description of that earlier experiment. This separate profile also quantifies
over **every nonnegative extra accumulated cost at every native state**. It does
not add that extra cost to policy features, action legality, or transition
probabilities. Existing native `charges` features remain unchanged.

The fixed domain has unit Q32 discount `S=2^32`, realized terminal atoms
`{-S, 0, S}`, nonnegative fees obtained by individually rounding each actual F64
edge-fee word to Q32 with ties to even, and clipping to `[-S,S]`. The environment
uses the source-bound historical benchmark transition packet with its fixed
TRAIN-calibrated decoder, each row separately normalized. Policy features still
come from each unchanged checkpoint encoder. The stored reference law is not an
exact continuous CTMC, population decoder, or authenticated market model.

## Complete proof domain

For each fixed policy and native state, the Rust core enumerates complete suffix
terminal-type/future-fee pairs. A path utility has a single hinge at `S-F` for
STOP or `2S-F` for a correct submission. An incorrect submission has threshold
zero and contributes the constant `-1` throughout the nonnegative cost domain;
there is no missing positive knot from that atom. Both policies contribute to a
common set containing all positive hinge locations and `0,2S`.

At each common knot, the core calculates exact dyadic intervals using shared-row
coupled differences intersected with independent policy value bounds. Additional
queries at child costs are computed as dependencies; they are not substituted
for common comparison knots. For a single fixed admissible law, the **actual
value difference** is affine between common knots. Nonnegative endpoints prove
nonnegativity throughout each interval. This does not assume the interval
optimizer's lower bound is itself affine. Above `2S` both values are exactly
`-1`, so strict improvement at every cost is neither required nor claimed.

The root mean condition is separate: the uniform requested-cohort mean at extra
`C=0`, minus a declared external edit cost, must strictly exceed the requested
minimum gain. All comparisons use exact integers/rationals; displayed decimals
do not decide acceptance.

## Actual fixed experiment

| Binding or measurement | Actual value |
| --- | --- |
| True training checkpoint | `608e4f54ebf89d85f9778a26034144c6c7cc3f5f8e0b988cbcd9a5ac57dcb937` |
| Joint91 candidate | `1baf14262fae5adb2bfdbfe4e8dca6332492b644612ac4f97cf29fd1b6ed1ead` |
| Environment packet | `776d8403bf00e8ed36c9b9d64a4826818e8f37c455b6f364b40ecdc87edcb6b7` |
| Numerical implementation, 16 named source files | `ac06fce76ce312dbd470ad5b27c85018862479819ad975f55251794ba5b489fa` |
| Qualified reader binary | `538e8e0c0bfdc49dc43c18a390a3b7b478616006d2baf3248725843c718297ea` |
| Original native states | 29,215 |
| Common comparison knots | 70,908 |
| Evaluation queries including dependencies | 104,513 |
| Strict negative / unresolved comparison knots | 229 / 0 |
| Worlds containing a strict negative knot | 35 of 64 |
| Root `C=0` mean gain, displayed outward | `[0.00888819348039935, 0.00888819348178648]` |
| Rust quality call wall time | 0.616900206 seconds |
| Complete actual comparison and independent checking | 4.843088358 seconds |

The actual durable job is `1a24454b6a3-e37d-d43d`. Every exact suffix, knot,
query-domain, query-value and comparison-value digest, root interval, count and
first counterexample matched an independent checker that uses memoized suffix
enumeration and simplex-vertex extrema. The probability/BFS basis is the already
qualified, source-bound reference graph; this experiment does not claim a new
independent continuous-physics proof.

The dedicated reader also refused an old profile and a wrong reference packet.
The first execution attempt had **zero** quality calls: its single-link gate
correctly rejected Cargo's hard-linked build output. The successor copied the
same binary bytes into a create-only, single-link executable and retained the
original failure. No mathematical gate or candidate changed.

## A structural counterexample

In ordinal 1, native state 216, the baseline immediately submits outcome zero
while the candidate waits. Every first WAIT branch charges Q32 raw `53687091`.
At extra cost raw `8536247501 = 2S-53687091`, the candidate has already reached
total cost `2S`; every future utility atom is therefore `-1`. The baseline still
has positive correctness probability and obtains an interval near `-0.9916131093`.
The candidate difference is strictly negative, near `-0.008386890687`.

This is an instance of a necessary condition, not just one unfortunate numerical
point: replacing an immediate submission with a continuation whose every first
edge costs at least a positive `f_min` cannot preserve all-cost value when the
old submission has positive correctness probability. See the preserved exact
input and independent scalar verification under `related_analysis/`.

The companion application note retains a separate F64/Q32 fee-rounding bridge.
Even a zero-fee immediate-submission proof of NDU improvement does not by itself
prove the existing F64 linear guard when its exact lower bound is zero. Separate
linear and NDU gates remain necessary for the compiled candidates.

## Reproduction and publication boundaries

`all-cost-inputs-evidence.tar.xz` is a lossless 4,415,620-byte archive, SHA256
`ed69b3b1ee1fc9711d469ec0ca6dc3dc9951c92779c763f01013b67c2fbcca4b`.
It contains all 32 pairs of preceding raw graph requests/responses, all actual
new requests/responses, the complete execution protocol, source manifest,
qualified reader, independent checking sources, failure receipt, and exact
counterexample input. Nothing is executed when it is read.

```bash
python verify_science_archive.py all-cost-inputs-evidence.tar.xz
python verify_science_archive.py all-cost-inputs-evidence.tar.xz --replay-fractions
```

The second command performs only exact arithmetic over archived graph words;
it launches no native executable and performs no new model forward. The archive
verifier does not qualify the full Runtime transaction owner.

The core's actual isolated build passed 38 tests, Clippy, and its release build.
The full Runtime qualification below uses a separate 30-source owner identity
and 759-file compile manifest. No active model, service, or incumbent pointer is
changed by this work.

## Actual full Runtime owner

The complete CLI was built and tested on the existing ROG worker with Rust
1.95.0 and nextest 0.9.137. This was an explicitly qualified dev/test profile:
optimization zero, no debug data, no LTO, 256 codegen units, one compiler CPU and
a 5 GiB cgroup cap. It does not claim that a normal release build was run on
that host. The actual CLI is 126,111,152 bytes, SHA256
`23b973026b5890629f196f3c33b209b0c9546cbf195b78d9728860f8ec024a80`.
Its named owner implementation is
`3e9105a2d6ecd7995c7d57dc8e8ed3da2912366b9a5360122b5e20842d2bfcee`,
and the complete compiler input manifest is
`e43b2069856f7b13cb8944cdc67f12386ea9eec4d6c565e3fa73cc017cf96099`.

All 88 selected full-library tests and both external MCP regression tests
passed. The library set includes the existing actual process interruption and
recovery tests, all-cost arithmetic tests, and the new all-cost owner fixture.
These are targeted tests; the new PR's separate full CI remains its own gate.
The successful successor took 224.585 seconds and reused only the predecessor's
actual passed formatting and no-default Clippy stages. Peak observed cgroup
memory was 4,031,877,120 bytes; host full-memory PSI never exceeded 0.30% in its
retained samples.

The negative checkpoint then ran through the actual registered
`weight_policy_semantic_roundtrip` on all 64 schedules in one request, followed
by an identical-request completion replay. Both returned a rejection and an
authenticated complete inverse. The entire native quality dictionary matched
the preceding reader, including every remaining-query cap and domain/value
digest. Intent, completion, semantic result and first rejection retained their
identities across replay. Three further calls refused a self-rebound wrong
reference packet, an incorrect full baseline weight word, and a wrong owner
implementation identity before changing either isolated owner store.

This actual job, `1a2449841ca-e37d-da22`, completed 143 checks and 7 MCP RPCs in
21.158 seconds. It sent **no separate patch or restore RPC**. The native owner
performed both publication and inverse. Candidate and inverse were each checked
over their entire 419,464 bytes, and the original source stayed unchanged. The
two owner records have SHA256
`d4a022b9cbfae73433292fd4fcfd36f75c44340aa31a7e799a1a7597aec7452a`
and `bbeb6b8a54b455ee688938325a0dccb7ecc9c51c20031ad4ce3e0a6fa0b1cfbb`.
Caller JSON hashing and Rust typed-canonical request hashing remain separate;
neither is substituted for the other in the retained audit.

`archives/negative-owner-evidence.tar.xz` preserves all 52 original files,
including the complete request, actual tool schema, both responses, complete
artifacts, intent, completion, first failure, request audit and compressed RPC
transcript. Its 2,632,716 bytes have SHA256
`bcb7bb41256b4bdf88527d2587b87d16ae34bf753645b568f964078c151a17bc`.
The portable verifier performed 296 checks without running a model or native
executable:

```bash
python verify_negative_owner_archive.py archives/negative-owner-evidence.tar.xz
```

It independently checks retained bytes and receipt relationships. The historical
before/after store snapshots and process-ownership observations remain evidence
of the pinned executing harness; reading an archive does not create a second
live transaction qualification.

## Separately frozen positive terminal-preserving candidate

A subsequent compiler experiment used the structural counterexample to narrow
its action class: retain the baseline action, or change to an immediate zero-fee
submission whose original linear and zero-cost NDU advantages are both certified
nonnegative. It did not replace the negative joint91 record. The first eligible
proposal in the fixed TRAIN target order was the terminal61 checkpoint,
SHA256 `b30172388ef98765eb05e4859b71cb851086a91ded18acaacc225280c1f8f921`.
It changes 61 Q-head F64 words, with the other 4,177 words and non-network fields
protected. Candidate construction and matched-gradient comparisons belong to
that separately sealed scientific study; this directory records its subsequent
owner qualification.

The same full CLI and 30-source owner evaluated this candidate on all 64 TRAIN
schedules in one native transaction. Its 29,215 states, 70,251 common knots and
102,301 evaluation queries had no strict negative or unresolved comparison knot.
Its uniform root `C=0` gain was
`[0.0039018128941836964, 0.0039018128946724973]`. The proof covers all nonnegative
extra costs in those fixed graphs, while strict improvement concerns the
displayed zero-cost cohort mean. It does not establish performance on new
schedules, a live market, or a calibrated monetary edit cost.

Actual job `1a2449f5a86-e37d-dac1` completed 249 checks and 3 RPCs in 10.926
seconds. The native owner accepted the proof and still produced the complete
inverse, as required by this isolated qualification tool. The candidate artifact
SHA256 was `7d38a189ca8175bdb660c9a917a63c250f1b000142735b0e751665536647ab87`;
the inverse matched the same complete original overlay as the negative case.
The original source and active model pointer were unchanged.

`positive-terminal61/` retains the unmodified sealed plan, executing harness,
complete 518,859-byte result, input manifest and authoritative process/readback
receipts. The complete result SHA256 is
`2df1edd4c6b93a928e99b39c138414bb1bfc34bcc03c5fca7544fd57d3ce764e`.
Every quality field was compared with the preceding source-bound reader, with
only the per-world query ceiling recomputed from the full request's remaining
budget. All 64 public strings match the negative archive exactly. Its input
manifest preserves the separate full candidate and prior scientific receipt
identities; this compact owner record does not replace that scientific study's
complete compiler and gradient evidence.

## Preserved full-build failures and resource routing

| Attempt | Actual outcome | Wall seconds |
| --- | --- | ---: |
| Pocket first build | Host full-memory PSI above 1% for 10 seconds; owned compiler terminated and reaped before tests started | 131.463 |
| Pocket successor | Fresh PSI 6.82%; admission refused before any compiler or test started | 0.273 |
| ROG first build | Full library compiled; 33 tests passed and 55 failed creating fixtures with `QuotaExceeded` in default temporary storage | 246.947 |
| ROG successor | Same 759 source bytes and test filter; private temporary directory on the qualified output filesystem; 88 library and 2 external tests passed | 224.585 |

The stale expected test count was corrected upward from 87 to the actual 88;
no test was removed. The new temporary path was checked with a 64 KiB
write/fsync probe. The PSI, memory, disk, single-CPU and termination gates were
retained. Original failures, resource samples and exact successor diffs are
under `owner-v1/` and `owner-rog-v1/`. A timeout is a safety cap, not a request to
occupy resources for that duration.

The requested cloud preference was checked again through existing official
Runtime account commands. Colab's known allocation remains
`ALLOCATION_NOT_OBSERVED_NO_RESUBMIT`, so readiness refuses another allocation.
The known Kaggle B49 CPU request remains `UNKNOWN/MAY_HAVE_BEEN_SENT` in its
retained job ledger; this status read is not a new successful remote observation.
No unknown task was resubmitted, and no credentials or holds were changed.
`CLOUD_READ_ONLY_RECONCILIATION.json` preserves the exact read-only requests and
responses. Earlier public SCAN experiments used Runtime-managed Colab T4; this
all-cost proof and owner qualification use bounded CPU arithmetic and Rust
compilation on already authorized hosts.
