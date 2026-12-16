# Full native VERIFY semantics correction: source implementation

## Scope and source baseline

This is a separate source revision after the v3 filesystem async-layout fix.
It preserves the original 30 test definitions and all original 12 filesystem
test definitions. The source baseline is the existing full Runtime commit
6ca0a2a6dd7404901e49e725b57209ddfa1a4964 plus the already reviewed isolated
filesystem integration and boxed-dispatcher correction. It does not modify the
frozen v2 failure, v3 attempt, successful original30 workspace or any Git ref.

The preceding gap report is blob 468e16f982258b10771c6c8520c1c67ea909832e,
10041 bytes, SHA 94c9c352f444dea94f843c360624dcb976150cee7e2fe3053a1709cc5186633c.
Its source/actual evidence pins remain the authority for the confirmed defect.

## What the implementation changes

native_domain_verify.rs checks the complete fixed fit53 scope-2 before/event/
after frames. It accepts only a VERIFY operation, qualified source/image
identities, all 24 separately manifest-pinned bindings, all native header
counters, receipt chain, old-controller sequence 8 and its full valid phase 6
or phase 8 state, the exact twelve signed Q32 intervals, and all 1024 expected
output bytes. The direct inverse of an interval score is never inferred.

The integer risk calculation uses i128 for four-bound sums. Because every
admitted signed bound is in [-2^55,2^55], each sum lies in [-2^57,2^57].
Consequently its comparisons exactly reproduce the qualified modular-u64
two's-complement implementation without any signed overflow or F64 rounding.
Malformed bounds refuse; they are not converted to UNRESOLVED.

PASS is exactly successful native phase 4/verdict 1. FAIL and UNRESOLVED are
successful native phase 6/verdict 2/3 transitions, both returning 1024.
A protocol refusal preserves its entire u64 status and requires the whole
distinct output buffer to remain 0xa5. It is not a scientific risk failure.
For refusal the full valid native input remains EDITED, so a local reversal
still cannot claim a completed native rollback.

The original adapter now retains the exact ExpectedGateReturn within the
opaque VerifiedGateReturn. A fresh typed join consumes that opaque value and
checks all request/frame/image/authority identities before applying the
semantic classification. Neither the raw frame diagnostic API nor a
serializable Semantics record can mint the opaque original terminal.
accepted_state retains backward compatibility but now documents that status
1024 includes FAIL/UNRESOLVED, not just PASS.

The filesystem resolver now explicitly refuses the unsupported
F32-safetensors-to-fit53-F64 bridge before retaining a Verify intent. This is
necessary because the actual publisher has no qualified raw/canonical/gzip
mapping for the fixed F64 network. The future typed-join path is concrete Rust
code but is deliberately unreachable through this F32 tool until the genuine
backend/owner-closure obligation is implemented and qualified. No operator
digest or arbitrary stdout can silently enable a nonexistent bridge.

Durable gate metadata carries the explicit semantic disposition and native
counter domain. A real risk FAIL/UNRESOLVED status 1024 can accompany artifact
Restored; it cannot become GateVerified. The staged-model generation remains
separate from native active/candidate generations. Artifact inverse results
explicitly retain native rollback pending and do not claim native state
restoration or production adoption. Legacy gate records lacking the new full
semantics fail closed instead of being automatically relabelled.

## API and trust limits

PreparedVerify::from_operator_manifest(raw, expected) validates a closed,
unique-key, at-most-32768-byte private frame manifest. It embeds full before and
event hex; expected binds the exact manifest SHA, complete input hashes and
original request. The 24 bindings are equality-checked against both frames.
The manifest also pins full old-controller bytes and the expected complete
after-state hash.

PreparedVerify::inspect_retained_output(status, bytes) is pure byte analysis
and always labels fresh_native_terminal_observed=false and
model_quality_claimed=false. This supports later review of retained historical
originals without new HIA calls. It cannot authorize a mutation.

PreparedVerify::join_original(observed) consumes a genuine opaque
VerifiedGateReturn and constructs a non-Clone, non-Deserialize typed joined
value. It authenticates original-job identity plus domain frame semantics.
It does not itself establish the independently qualified runner/source closure,
the truth of scientific intervals, or the relationship of F32 and F64 models.
owner_closure_sha256 is an explicit outstanding authority obligation, not a
self-certifying stdout claim. The current F32 admission refusal prevents this
gap from being represented as a working production Verify path.

The historical real consumer has one genuine positive VERIFY within its
six-call original owner envelope. Its retained per-call frames can be checked
through the pure retained-byte API. The current one-call stdout decoder is
not compatible with that envelope, and this patch does not rewrite it,
manufacture an opaque terminal or rerun the image. Original qualification
FAIL/UNRESOLVED outputs are actual native results on synthetic fixture inputs;
they are not new negative checkpoint-quality experiments.

## Meaningful tests and execution gate

Twelve new semantic test functions cover PASS with distinct native counters,
four risk-failure causes and three UNRESOLVED cases, old-controller failure
override, all 24 input bindings, every one of the 1024 output bytes, generation/
operation/reserved-word mismatches, all 17 controller bindings and receipts,
signed Q32 boundaries including an out-of-range positive-NaN word interpreted
as an integer, full-u64 wrapper
refusals, duplicate/extra manifest fields, wrong profile/image/original request,
receipt chain and durable disposition validation. A direct test checks the
actual unsupported F32 admission function without observing any job.
All are explicitly synthetic where data is fabricated.

Two additional tests exercise the real State::validate mapping with synthetic
retained metadata: FAIL/UNRESOLVED 1024 is valid only with artifact Restored;
PASS 1024 cannot be relabelled a completed native rollback. These do not
construct a NativeTerminalOutput or VerifiedGateReturn.

run_native_verify_semantics_tests.py builds the real complete crate with the
existing Rust1.95, offline locked dependencies, target opt0/CGU16 and unchanged
six-GiB child/eight-GiB outer budgets. It enumerates all 56 WSP test definitions
exactly, executes 34 selected cases (8 unchanged adapter decoder tests,
12 unchanged filesystem tests and the new 14 cases), preserves every result,
rehashes the full source before/after and reaps all children. The unchanged
22 owner-contract table tests retain their previous real qualification and
are not redundantly rerun here.

The new full workspace is 11028 files / 250115930 bytes. Original Git
SOURCE_AUTHORITY remains unchanged; the exact 12 modified/new target pins
override only these files in the already qualified source materializer.

## Validation actually performed so far

Every one of the eight new/changed semantic source blobs was fetched back and
matched in full. The semantic delta git apply --check against the boxed v3
source passed. The new runner AST and compile-to-code parsing passed; it was
not executed. Creating an additional local full-copy patch-check workspace
encountered scratch ENOSPC; only that newly created incomplete temporary copy
was removed. No prior source/evidence was removed. No Rust compiler is
available locally, so zero new Rust tests, native invocations, model calls,
H calls or ref changes have been performed by this author.
The actual compilation/34-test gate remains pending. A separate bounded host
read-only decode of the retained original VERIFY frame has now completed as
reported below; this is not execution of the new Rust parser or native image. No claim is made that their source
definitions already passed.

## Final review and original sample

An independent static review by /root/native_snapshot verified the complete
checker and pinned original gate/contract SHA values. It found the VERIFY
branch, phase-6/8 controller rules, all 24 bindings, exact Q32 decision and full
after-state reconstruction consistent. No execution occurred in that review.

Q32 frames contain signed integers. A raw word does not carry a floating-point
type: some F64 NaN encodings are valid integers in this domain. The positive-NaN
test word is rejected by its integer magnitude, not by an F64/NaN test.
A source encoder must reject nonfinite floating inputs before conversion.
This decoder does not claim to infer an integer word's original floating type.

Root supplied Runtime original call-04 INTENT7123090bb11273d95cab35424c71dbec989a071e
and RETURNc28fe1c9378d3e1681965eed5106cddabdcf1d47, plus heptatrader original
AUTHORITY a19f5692366839b65a27032e296237188e2d298a.
Their complete bytes/SHA match the published original manifest. A local
integer decoder actually checked all 24 domain / 17 controller bindings, unchanged
full input frames and every 1024 after byte, under 128 MiB AS and 5 CPU seconds.
It observed retained phase 3 -> 4, sequence 3 -> 4, active 1, candidate 2, risk PASS 1.
After SHA: e16be43c852e894a9fb2321434d9e63b86af06063b92036d3e125a8619e4dbb9.
This was original H 1a27b9f1533-10ced-1e92e byte review, zero new H/native/Rust/
model/interface execution. Public review result e07fa2143af1ce10ed6337745e1a18744534648a
is 1493 B / SHA 9eeb75a52b4dad57f3651bc9542e4fcff275c93aeb448fe6853e73574a491849.
The actually executed script embeds private authority metadata and is retained
in heptatrader only: b0bfc029353e81804274e73b607bc4583fa35fe2,
35897 B / SHA 0cdcb9e8dfd7c99a52b5686cd224dc7f43a0d19411c555a6bed259ee52dc56e9.

Root independently reported the prior boxed-dispatcher FS v3 real job
1a27d877fb4-10ced-1fd29 completed 12/12 PASS, zero failures, all descendants
reaped, unchanged original test bodies/thread stack/caps. Its RESULTS is
15890 B / SHA ff2ea77c40c1382abc3c2b6c1c1daa85a49ba7372bf29ef307469e3d36f19f86.
That resolves the observed stack aborts in that exact configuration, not
qualification of these new 14 definitions or a real-model/native-observer path.
