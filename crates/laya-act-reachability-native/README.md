# Native exact-real ACT reachability profile

This standalone Rust profile proves a narrowly specified absence of an ACT-to-ESCALATE change before an Agent searches inside that same weight ball. It reads complete, SHA-bound safetensors and retained inputs and computes its own exact margins and norm bounds. Requests cannot supply proof margins, hidden activations, norm caps or result receipts.

The profile is qualified on the actual five-tensor ACT slice, six-tensor current adapter, four-tensor scorer-only parent and 42 retained feature files. It is a separate prototype executable. It does not register an MCP route, edit weights, activate a model, or certify full Laya inference. The mature weight-program schema and Runtime dispatcher are unchanged.

## Mathematical claim

Write the declared real head as

$$
h=\operatorname{GELU}(W_1x+b_1),\qquad
y=(W_2+D)h+b_2,\qquad D=BA P_{64}.
$$

The frozen shape is $772\to256\to2$. $P_{64}$ selects hidden columns 0 through 63. Output 0 is ACT; output 1 is ESCALATE. The current adapter has $A\in\mathbb R^{1\times64}$, $B\in\mathbb R^{2\times1}$. The proof covers every effective matrix supported on these 64 columns, which contains the rank-one family.

Each supplied pooled vector fixes coordinates 0 through 767 and coordinate 771. The three confidence coordinates may vary independently over $[-1/1024,1025/1024]$. This cube contains every real softmax confidence triple and padding; no PRICE-scorer norm restriction is needed. All 42 masks must have seven valid options. Coordinate 771 must have exactly the stored F32 bits of $7/255$.

The verifier computes exact affine intervals $[z_j^-,z_j^+]$. The universal real-GELU enclosure

$$
\max(z,0)-\tfrac12\le z\Phi(z)\le\max(z,0)
$$

gives $h_j^-=\max(z_j^-,0)-1/2$ and $h_j^+=\max(z_j^+,0)$. To justify the enclosure, the difference from ReLU is $a\Phi(-a)$, $a=|z|$. For $a\le1$, this is at most $a/2\le1/2$. For $a\ge1$, Mills' bound gives $a\Phi(-a)\le\phi(a)<1/2$.

Using each output-row difference's exact sign, the verifier computes a lower margin $m$ for the zero-ACT parent. It derives the integer ceiling $H$ of the largest possible first-64 hidden norm under those intervals. Cauchy–Schwarz bounds the margin loss by

$$
\sqrt2\,R\,H \le \frac{99}{70}RH.
$$

Norm caps come from stored words and exact squared comparisons: the base norm on a $1/1000$ grid and current $BA$ norm on a $1/10^6$ grid. They are not caller-supplied constants.

For the original-parent ball, the allowed radius is $\|W_2\|_F/200$; the conservative proof radius is $R_0=u_W/200$. The parent has no ACT tensors. The exact reviewed resident source binds its $B=0$ constructor and scorer-only restore semantics.

For the current-centred ball,

$$
\|D-D_c\|_F\le\frac1{200}\|W_2+D_c\|_F,
$$

the triangle inequality gives the outer radius about zero

$$
R_c=u_D+\frac{u_W+u_D}{200}.
$$

The two centres remain distinct. This is a conservative outer bound, not the tighter current-centred margin.

Only a strictly positive remaining lower margin proves a row. All 42 rows must pass for `PROVED_BOTH_DECLARED_REAL_BALLS`. A nonpositive bound produces `ABSTAIN`, which does not show that a successful edit exists. A lower ratio with zero denominator is `null`.

## Admission and arithmetic

The schema `hepta.laya.act.exact-real-request.v1` requires `head`, `adapter`, `parent_adapter`, `resident_source`, `original_model_source` and exactly 42 `features`. Every item supplies complete lowercase `bytes_hex` and full `sha256`.

| Input | Required stored layout |
| --- | --- |
| ACT slice | F16 W1 [256,772], b1 [256], W2 [2,256], b2 [2]; F32 temperature [3] |
| Current adapter | F32 ACT A [1,64], B [2,1], and four named scorer tensors |
| Parent adapter | Exactly four named F32 scorer tensors |
| Each feature | F32 act_input [1,772], g/m [1,7,768], original_act [1,2], original_price [1,7]; BOOL marker_mask [1,7] |
| Source witnesses | Complete UTF-8 bytes matching both reviewed source SHA values |

Unknown fields, duplicate JSON keys, wrong layouts, shape/extent overflow, gaps, overlaps, trailing unaccounted bytes, invalid BOOL values, nonfinite words, duplicate feature files and unreviewed source identities are rejected. Retained observations and g/m are bound and admitted but are not used as margins or hidden activations.

F16/F32 words decode to exact dyadics. Large arithmetic uses the existing 8,192-bit checked integer kernel. Dense affine accumulation uses checked i128 under an explicit input magnitude/denominator profile. Overflow or an unsupported scale rejects instead of rounding or saturating. Exact rational output means `coefficient_hex / denominator_hex * 2^exponent`; odd common factors need not be cancelled. No floating-point GELU/erf or head evaluation occurs.

## Completed qualification

The [qualification packet](../../docs/qualification/laya_act_exact_real_20261202/README.md) records:

- Eight synthetic admission, arithmetic and centre tests passed in each feature configuration; both Clippy configurations and the release build passed.
- One actual Rust proof matched 305 exact rational values and 42 integer hidden-norm caps against an independent Python Fraction implementation.
- Six actual admission controls rejected a caller norm, wrong feature SHA, false mask bit, wrong k/255, nonfinite weight and unreviewed source.
- Actual native admission plus proof used 0.057741 child CPU seconds and 0.058447738 wall seconds. This is one qualification measurement, not a speed benchmark.
- Minimum remaining margins were approximately 2454.949084 for the original ball and 2450.441632 for the current-centred outer ball. Minimum necessary-radius/allowed-radius lower ratios were approximately 182.837346 and 137.031566.

The 42 rows were already retained and examined. This adds native verification, not independent holdout evidence or model quality. A scratch reset preceded the first native proof. The complete request was recovered with its unchanged SHA. Lost Python result files were replaced by an explicitly new exact computation; six retained scalar checks passed. The new hashes are not presented as the old files' hashes.

## Build and use

Run in this crate's directory so its checked-in target configuration applies:

~~~sh
cargo +1.95.0 fmt --package hepta-laya-act-reachability-native -- --check
cargo +1.95.0 test --locked --all-features
cargo +1.95.0 test --locked --no-default-features
cargo +1.95.0 clippy --locked --all-targets --all-features -- -D warnings
cargo +1.95.0 clippy --locked --all-targets --no-default-features -- -D warnings
cargo +1.95.0 build --locked --release --all-features
./target/release/hepta-laya-act-reachability-native < request.private.json
~~~

Requests and successful proof/abstention reports are checked against a 16 MiB limit; each safetensors file is at most 2 MiB. The executable reads stdin and writes stdout only. A proof or abstention exits 0, rejected admission exits 2, and output failure exits 3. The manifest is a named-source binding, explicitly not a complete execution closure.

## Practical boundary

The theorem covers real GELU and real effective-matrix balls for supplied representations. The installed backend rounds effective weights and executes two separate F32 LoRA maps. Arbitrary factor gauges, intermediate overflow, fused operations and backend GELU errors remain outside this certificate. It does not establish full 321M inference, future behaviour, PRICE invariance, financial return, or deployment of an Agent tool.

An Agent may use a valid report to avoid searching this same ACT family on the same bound inputs. Expanding support or radius, changing the representation/trunk or option count, or claiming F32 coverage requires separate qualification.
# Additional fixed-H F32 factor profile

`hepta.laya.act.factor-f32-fixed-h-request.v1` is a separate, conditional
profile. Its typed request contains three complete SHA-bound byte blobs:
`model_request` (the existing complete exact-real admission request),
`capture_report` (the reviewed v2 small-head capture receipt), and `hidden_f32`
(42 by 256 F32 little-endian words). It admits all original complete features
again and cross-checks their exact input words against the capture. No caller
margin, norm, precomputed proof value, or arbitrary factor bound is accepted.

The kernel computes both original and current exact BA matrix centers from
weights, checks the current rank-one factor norms against the new bound of
one, and derives an exact rational rounding envelope for at most 644 RNE32
primitives per logit. It proves or abstains separately for the two 0.005
relative matrix balls at the fixed captured representations. Existing
exact-real GELU request semantics remain available under their original
schema.

A positive result is conditional on the declared RNE32 expression profile and
the authenticity of the captured hidden representation. The binary does not
prove an opaque PyTorch/BLAS implementation conforms to that profile and does
not authenticate a caller-supplied execution receipt. It does not certify
joint scorer/representation edits, the deployed floating F64 norm-report
filter, a stored-F32-matrix ball, or a full 321M model no-go. Every such scope
and authority flag stays false. The executable remains standalone with no
MCP registration, production activation, or checkpoint write.

## Additional confidence-cube and stored-F32-matrix profile

`hepta.laya.act.confidence-cube-stored-f32-request.v1` is independently typed.
It contains `model_request`, the complete original admission request, and
`upstream_source`, the complete reviewed confidence-feature source witness.
Both are SHA-bound byte blobs. No caller margin, interval, hidden value, norm,
activation-error choice, or precomputed result is accepted. The verifier
always reports all four fixed `(cube upper, activation error)` pairs:
`(1,0)`, `(1,1)`, `(2,0)`, and `(2,1)`.

It reconstructs W1 intervals from fixed pooled768, W1, b1, and the k=7 word,
allows the three confidence coordinates to vary over the whole named cube,
and permits activation gates to change. First-layer RNE32 errors use the
1546-primitive envelope. The real-GELU/ReLU enclosure is enlarged by the
specified whole-interval activation-error assumption. These assumptions are
not inferred from the captured rows or certified for opaque backends.

The original and current centers use the actual stored-F32 matrices
`D(C)=RN32(W2+RN32(BA))`. A separate integer RNE32 quantizer reconstructs
current-center parameter words, including signed zero, subnormals and ties.
The stored-word ball is bridged to an outer exact BA ball. Candidate A and B
need not satisfy individual norm caps, but must be finite F32 rank-one P64
factors with finite final readouts and conforming expression semantics.

The parent adapter is provenance with its own complete schema and SHA. Its
scorer words need not match the current adapter. A candidate scorer may
change only while pooled/W1/b1/k remain fixed and its confidence output lies
inside the named cube. This condition does not establish PRICE quality or
admit arbitrary upstream representation changes.

Every row, center and profile is retained. A nonpositive or unavailable bound
is `INCONCLUSIVE`. A positive certificate retains false flags for opaque
backend conformance, globally proved activation accuracy, equivalence to the
historical F64 norm-report filter, PRICE improvement, full-model or universal
infeasibility, and production eligibility. The previous profile declarations
are unchanged. See `CONFIDENCE_CUBE_PROOF_ZH.md` for the reviewed theorem and
`CONFIDENCE_CUBE_ARITHMETIC.md` for the independent integer/storage bounds.

