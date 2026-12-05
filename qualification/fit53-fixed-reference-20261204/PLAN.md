# Fixed reference-law native qualification, prospectively scoped

Base Runtime source: `1eaaf500e4cbe026ad17dbe411c2ae59ba6ed414`.

The independent benchmark physics asset is the original 12 transition tables
(33 states, 13068 raw F64 words), imported from the historical NPZ at private-ci
`2d0120e208ed81515837a7530c9f6943af03e87f`. Decoder C is the unchanged fit53 TRAIN64
calibration reference. It is not a known FullHX population law. The frozen packet
SHA256 is `776d8403bf00e8ed36c9b9d64a4826818e8f37c455b6f364b40ecdc87edcb6b7`.

The new profile evaluates the exact separately row-normalized stored T/C, with
exact real reliability/failure complements, through existing outward numerical
enclosures. It does not replace the historical raw tables or claim exact
continuous-time physics. Both actual policy encoders retain their own raw T/C.
Environment construction accepts no policy checkpoint; its private adapter
reuses only the existing native distribution kernel and never executes a
network. Candidate changes outside the 4324 network words remain refused.

Six candidates are fixed by MODEL_SET.private.json (source manifest SHA256
`8e890e88c64a2051f0b9960a34952386d677bd58eb5ba1cca188df44f77996b6`), with true-trained
`608e4f54ebf89d85f9778a26034144c6c7cc3f5f8e0b988cbcd9a5ac57dcb937` as baseline.
The two already disclosed public schedules have hashes
`1b51c51f450a0c4acea6c8b20750aa0a9dbf89762d505b797952dc96c160caab` and
`16cf08ada19c85c54116326ec6492119b8e9704a67852dd6c14e31ee04c1ef2d`.
There is no new draw, optimizer, fit, candidate search or selection on this law.

For every candidate, independently enumerate the environment positive-support
full causal state graph. Do not import old state counts, graphs or posterior
values. Recompute the general coupled policy-value difference and intersect
with independently evaluated candidate-minus-baseline value bands. Evaluate
both schedules even after a negative state; report root mean and all-state
noninferiority separately. Never reuse the structural terminal-permutation
nonnegative proof under a different law. Declared edit cost and threshold are
zero for this disclosed mechanism comparison; no actual priced-net claim.

First run a small Rust reader qualification and separation regressions using
Rust 1.95.0, locked dependencies and nextest process isolation. The exact
source/lock/command/binary and executed resources must be retained. Per-call
cooperative math deadline 30 seconds; outer per-call termination budget 40
seconds, 1 CPU and 2 GiB, no GPU. Compilation has a separate bounded 600-second
wall budget. Preserve first failed attempts, do not turn incomplete graph
coverage or numerical ambiguity into acceptance.

Required controls: exact packet/word pins; wrong/rebound packet; original
network-only edit scope; independent environment graph invariant under changed
policy beliefs; policy outputs must still change when their beliefs change;
same-law compatibility with the old generic Delta; no-op zero gain; negative
first world does not skip the second; incompatible structural proof rejected;
expired deadline/missing table refused. Actual F64 policy score words must be
compared against the previously retained own-model reader at matching complete
state keys. Reader output is bounded; no production/effect/adoption permission.

Artifact-owner integration and a full-service MCP invocation are a later
qualification gate, not implied by the standalone reader build.
