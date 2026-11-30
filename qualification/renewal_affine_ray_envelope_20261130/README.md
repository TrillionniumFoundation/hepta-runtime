# Shared-alpha native affine envelope

This isolated Rust research crate bounds one finite F64 49-coordinate score along
one shared interpolation parameter. It adds no Runtime route, model edit,
optimizer, source admission or production permission. The qualified PR251 source
and root Cargo files remain unchanged.

The earlier complete-graph envelope bounds policy values on represented edges.
The Fixed-B cell encloses independently varying Q147 coordinates. The single-bias
kernel inverts one scalar threshold. This component instead retains the shared
alpha correlation in an exact affine score while bounding all rounding errors.

## Exact contract

All 147 input words are finite: hidden H49, parent row p49 and endpoint row q49.
Hidden magnitudes are at most one and the final hidden word is exactly one.
For each F64 alpha in [0,1], each coefficient is the single RN-even rounding of
the exact real p_i + alpha*(q_i-p_i). The 49 products are separately rounded.
The reduction has eight accumulators, five additions per lane, a three-level
pair tree, the final product and outer positive zero. There are 49 additions and
maximum leaf depth10. Gradual underflow and that exact reduction are premises.
Caller arrays and a matching digest do not authenticate any of these premises.

Let u=2^-53, eta=2^-1074, T=(1+u)^10. All following expressions use exact dyadics:

- a=sum(h_i*p_i), b=sum(h_i*(q_i-p_i)).
- M=sum(|h_i|*max(|p_i|,|q_i|)), H1=sum(|h_i|).
- E=[2u+(T-1)(1+u)]M + (H1+98T)*eta/2.
- I=T[(1+u)M+98*eta/2].

The constructor refuses I > maxFinite. Interpolation stays within the represented
endpoints. Interpolation and product error together are at most
2uM+(H1+49)eta/2. Rounded products have absolute sum at most
(1+u)M+49eta/2. Propagating errors through the ten levels adds at most
(T-1)[(1+u)M+49eta/2]+49T*eta/2. Their sum is E. Nonnegative absolute sums bound
every subtree by I, so the finite-range guard closes the no-overflow induction.

On [lo,hi], evaluate the exact affine expression at its two endpoints, take the
minimum and maximum and expand by E. The actual rounded score need not be
monotone. In particular the cancellation control scores 1,1-2^-53,1 at increasing
alpha while its exact affine slope is zero.

## Interface and evidence

The existing fixed_dyadic.rs is included unchanged. It decodes finite F64 words
exactly and bounds retained coefficients to8192 bits and exponents to16384.
No floating conversion or division computes an exact coefficient. Directed F64
output uses the existing finite ordered-key search principle, verifies adjacent
brackets and reads the chosen word back into exact arithmetic. Numeric zero
normalizes to zero; input/domain identities retain original signed-zero bytes.

The public API is build(&H,&p,&q,&mut Work), then Envelope::interval(lo,hi,work).
Envelope and IntervalEvidence have private fields and no deserializer. Their
input SHA binds H/p/q in this order plus the fixed profile. The algorithm SHA
covers lib.rs, enclosure.rs and the reused exact decoder, not an executable.
All F64 words on the evidence wire are little-endian hexadecimal strings.

intersect_supplied_box returns a separate ConditionalIntersection. Its output
explicitly leaves supplied-box validity and source/pruning authority false.
Both intervals must independently cover the same row, interpolation rule,
numerical profile and alpha domain before an owner may use the intersection.
A disjoint or nonfinite box is refused; arbitrary caller endpoints cannot create
new IntervalEvidence.

Work is caller-retained on error: one million exact operation attempts, at most
30 seconds or an earlier supplied cooperative deadline, and16 KiB per evidence
encoding. Counts do not replace an Ok typed result. Caps are not process memory
limits or hard preemption. The inherited add/sub can briefly form an8193-bit
integer before rejecting; the8192 bound applies to retained dyadics.

## Qualification

Seven necessary public controls cover independent Python Fraction coefficients
and intervals, nonmonotone cancellation, directed zero/subnormal/midpoint/extreme
words, input and overflow refusals, conditional-box scope, budget failures and
all three input streams including signed zero. PUBLIC_REFERENCE.json contains
four manufactured cases and sixteen intervals generated from the reviewed Python
source; REFERENCE_GENERATION.json retains that separate arithmetic cost.

The isolated workflow pins Rust1.95.0, checks formatting, uses the locked
dependency closure, builds and lints this crate, then runs only its seven controls.
Source hashes, test ELF, complete logs, attempted work and child cost are retained.
At initial publication compilation and these native controls were pending.
Source760620942cd07e5875f3ff37903ec92b9916982e subsequently passed all seven
controls, formatting, locked release build and Clippy in run46509447366,
job142168495891. The complete37251-byte job log is retained at
evidence/public_controls_7606209.log (SHA256
3449aab2575b6e94990113f33c668809372847ed79c7b864ad61de0c68e591c8).
The already-built test process used0.005705 CPU seconds and0.011549126 wall
seconds, including three public literal49 score evaluations. Build/lint CPU was
not measured; their Cargo wall times were10.05 and5.92 seconds.
Log-derived results are explicitly separate from a full artifact ZIP readback.
No original Runtime binary or registered route was rebuilt or re-executed by
this isolated qualification.
No original checkpoint, graph, head forward, DP, candidate selection or training
is performed. Existing strict Python/native0-of-5 results are not changed.

The Python reference is frozen at private-ci commit
c56c7b36afd784e9a524eddf08064f68b7f1e573,
qualification/wsp_affine_ray_bound_20261130/source/affine_envelope.py.
The initial formatting-only failure is retained; zero native controls ran there.

Source-owned graph/row binding, original numerical admission, a qualified old-box
adapter and full pending-cover integration remain separate steps. This component
does not claim global NDU optimality, edit cost optimality or model quality.
