# Independent static review: Q32 branching DAG

Reviewer: qvi_repair. Review mode: source, metadata and mathematical reasoning only.
Decision: **PASS_STATIC_MATH_AND_CONTROL_SCOPE_NOT_EXECUTED**.
Blocking findings: **none in the reviewed scope**. No source modification is requested.

This receipt is not a build, native qualification, compiler refinement proof,
or demonstration of model or trading improvement. The reviewer executed no
compiler, kernel, Fraction reference DP, synthetic graph constructor, model,
solver, checkpoint read or parameter write. Metadata SHA256 calculations and
Git reads/writes are not counted as scientific execution.

## 1. Exact reviewed identity

The authoritative source-review package is immutable Git blob
6c99500ca7c868184bbf8555deccf821e58534fe in
TrillionniumFoundation/hepta-runtime, 108275 bytes,
SHA256 c3b8ddeb3051a5dde641721f3e418e296c67c47f927d121ddb2e9a7baddadd29.
All 14 enclosed files were read. Every enclosed byte count and SHA256 was
independently recomputed. The 12 source entries agree exactly with the source
seal and protocol; the protocol also binds the seal itself.

Key identities:

| File | SHA256 |
|---|---|
| q32_branch_dag.pseudo | 922bd0c51fc1a0d1321a4bf12ccab8d5686bc5b6047f790cb717e50dfcdf8a1b |
| MATH_NOTES.md | e38fe52bb74e9ce2c13a51200ea345622b6214fc32ccc1072ef74d0b3dee65ce |
| SOURCE_PROTOCOL.json | c39c33ca21440f7cd611bd90efcbe3561831a04aec138ab167470a139168b9b2 |
| SOURCE_SEAL.json | 6f1ac16e90c9d8436d4ca651e1e2661b3582daf8ce76abb20455cc2801d61ac1 |

Additional immutable source reads:

- Old path source at runtime commit e94b8e00735fcb4f6f73b70bd9e6f954c1dbf30d:
  q32_path.pseudo, blob 9f636e7f3a9537a31607582ac11b28f9e8314486,
  SHA256 1fe924468357a514949395b25ebb06a2cea6bc0c2fd914786227f4176a7b6041.
- Compiler at Hepta commit 4eb5d1242f49745f5bceb2134e2db5f189952478:
  hia_native_byte_abi.py, blob 1c5e935b9544f824b1f589c36d34c8bf8a3aadce,
  SHA256 65393efd9d0fee950b45e06976f07c917e77843ad6ba151e39f20c763e54be39;
  this entire file was read.
- At the same compiler commit, hia_byte_wrapper_selection.py,
  blob 3c65c7435f9f8fdac848feaba3d72566dbb03980,
  SHA256 b126f85c0d8ffd05fd10754c502efdf341a2f4235754fdc6f1536bd98bdcd29f;
  this entire file was read.
- hia_program_native.py, blob b5ffa3f9266cf5c8e6bfb8cf90050bf58a1dd973,
  SHA256 df9b5dd322ff0d4fa896704fcba042ced1fa4361d52fa335bf2411bab1b3a05b.
  Identity was checked; review of this larger dependency was limited to
  implementation identity and build/receipt/ABI sections, not all backend code.

The retained signed_less and q32_product function texts are identical to the
old source. This static text comparison did not rerun an old qualification
or execute the build's separate planned AST comparison.

## 2. Full validation precedes every authored output write

entry first admits the output range, then validates the complete input header,
checks exact output size, and calls validate_states. Only a zero validation
status reaches the descending compute loop. All authored put calls reside in
compute_state or the final output-header publication, after this full pass.

Header admission checks n in 1..1024, A <=4096 and E <=8192 before calculating
their byte extents. Exact framing and both reserved header words are checked.
Within validate_states, a state's first action must equal the already
validated running action total; count <=16 and first+count <=A are checked
before action_offset is used. The analogous running-edge invariant and
count <=64 establish safe edge ranges before edge loads. The final totals
must equal A and E. This rules out unchecked huge offsets and unassigned
tail rows; it is not merely local row validation.

Every state is visited, including unreachable states. Every action is
validated, including masked actions. Every edge is validated, including
zero-weight edges and duplicate successors. Terminal rewards, action rewards,
masks, legal-action existence, strictly forward successors and row mass are
all checked before the first caller-visible write.

The reviewed reference foreign wrapper checks extent, nonempty-null,
pointer addition wrap and pairwise overlap before calling Core. Input and
output must still be live, correctly sized, stable allocations. Numeric
checks cannot prove allocation provenance or prevent caller races.

**This is validation atomicity.** After successful validation, asynchronous
termination, a hardware fault, or a compiler/runtime defect can leave a
partial output. The protocol explicitly preserves this distinction.

## 3. Integer arithmetic proof is noncircular

Let S=2^32 and R=2^30. For the ideal stored-input recurrence, nonnegative
coefficients with row sum at most one give by backward induction

  |V_i| <= (n-i)R <= 2^40.

First define the mathematical integer recurrence W using exact integer
addition and one nearest-even rounding per stored edge. Each edge rounding
has absolute error at most one half raw unit. At most 64 edges contribute
at most 32 raw units per action. The max operator over the same nonempty
legal set is 1-Lipschitz in the sup norm. Therefore

  |W_i - V_i| <= 32(n-i) <= 32768 = 2^15,
  |W_i| <= 2^40 + 2^15 < 2^41.

This integer recurrence is defined before reasoning about machine overflow,
so using its bound in the following machine induction is not circular.

For a magnitude m=hS+l and 0<=g<=S, the product routine uses l*g, h*g and
the quotient/remainder decomposition. The low product obeys

  l*g <= (S-1)S < 2^64.

The quotient before rounding is floor(mg/S), and nearest-even cannot exceed
the integer m. The increment rule handles both half-tie parities. Restoring
a negative sign with unsigned subtraction also handles the signed minimum
word in the retained general product domain. DAG inputs use the much smaller
proved value range. No direct overflowing g*x multiplication is used.

For the actual reverse loop, already computed child words represent W_j.
Any action partial sum has the conservative absolute bound

  R + 64(2^40+2^15) = 2^46+2^30+2^21 < 2^47 < 2^63.

Thus unsigned modular additions represent the exact signed mathematical
partial sums, even with arbitrary sign cancellation. There is no hidden
clipping, saturation or overflow repair. signed_less correctly compares
two's-complement words by sign bit and then unsigned order within one sign.

Metadata mass accumulation is at most 64*S=2^38 even for a row that will be
rejected for excess mass. Running indices are bounded before additions.
All admitted input byte offsets remain within the exact 294960-byte maximum.

The physical error bound is 2^15/S = 2^-17. It compares exactly the same
stored coefficients, rewards, topology and masks. It does not include
reward scaling, law quantization, model error or a nonlinear NDU driver.

## 4. Masked actions and first-tie semantics

A masked row is not exempt from validation. In compute_state, its mask is
checked before action_value, so it contributes neither a score nor a winner.
A nonterminal must have at least one mask-one row. Every legal score may
be negative; initializing chosen to NO_ACTION and admitting the first legal
row prevents zero from becoming an invented action.

Legal rows are traversed in supplied flattened order. After the first legal
row, only a strict signed improvement replaces the winner. Exact integer
ties therefore retain the first legal row. NO_ACTION=2^32-1 cannot collide
with any valid action index below 4096. Terminal states output their exact
reward and this sentinel.

Each stored duplicate edge is rounded independently; merging duplicates
would change the integer recurrence and is not performed. Missing
substochastic mass contributes zero continuation without renormalization.

The winner is the first maximizer of integer action scores, not necessarily
the ideal rational maximizer. The fixed qualification explicitly requires
retaining a case with an integer tie but a unique different ideal winner.
The separate conditional 2*eta action-margin argument is valid, but the
kernel does not calculate or certify such action margins.

For the row policy selected by W on this stored DAG, the same rounding proof
gives |W-V^pi|<=2^15 raw, and hence 0<=V*-V^pi<=2^16 raw. This is a policy
over allowed stored rows. It is not a proof that one shared weight vector,
or a policy unable to observe the law, can realize all selected rows.

## 5. Oracle, failure accounting and finite qualification

reference.py uses Fraction products and an independent floor/remainder
nearest-even rule. Its arithmetic does not reuse the limb code or modular
wrap. Framing and graph validation are shared with api.py, so the
independence claim is arithmetic independence, not two wholly independent
admission stacks. The malformed raw-packet cases separately exercise the
native admission path.

The fixed source declares 33 valid, 43 invalid and 2 allocated-alias native
call intents, plus 10 host refusals before image loading. Two reference DPs
per valid case give 66 reference intents. These counts are source-reviewed
planned limits, not observed successful calls in this review.

The source records and fsyncs each call intent before operation dispatch,
distinguishes attempted/returned native calls from completed host operations,
and preserves conservative upper bounds after interruption. Output equality
is checked byte-for-byte against the rounded reference, with exact rational
error comparisons against the ideal DP. Invalid and alias cases require
unchanged full allocations. RESULT alone is not qualification completion;
the matching COMPLETE and exact counters are required.

Build and qualification remain separate gates. CPU/address-space limits and
cooperative acceptance checks do not independently interrupt a stuck foreign
call; the external operator timeout is required as already stated. The
one-build budget counts one build API and one published shared artifact;
compiler internal re-emission and temporary linker object production are
not separate claimed scientific builds.

## 6. Compiler and runtime trust boundary

The upstream reference byte-wrapper source has the required guards, but
normalize_exports and emit_wrapper can dispatch through an explicitly
selected native owner. This review does not prove every possible selected
owner implementation. The pinned backend includes selected implementation
identity in its implementation digest, rechecks that identity during build,
and emits the digest and image SHA in the build receipt.

Consequently source review is conditional on the frozen compiler/ABI/image
binding and the later root build readback. It does not replace the existing
BUILD_BINDING gate or justify claiming compiler soundness. The whole backend,
external linker, loader, hardware and caller allocation discipline remain
trusted as disclosed by the source protocol.

No blocker was identified for the reviewed stored-DAG contract. No new case,
budget increase, source change, transport route or scientific execution is
requested by this review. Only the already frozen root-controlled build and
qualification gates can produce further evidence.
