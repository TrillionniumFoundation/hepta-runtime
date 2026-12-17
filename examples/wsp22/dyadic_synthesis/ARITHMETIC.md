# Native finite-neighborhood synthesis: bounds and optimality

The executable is emitted directly from `w22_dyadic.hepta` by the pinned HIA
compiler. Python authoring constructs the HIA program; Python does not enumerate
or choose candidates during a call to `w22_dyadic_synthesize`.

## Exact representation and integer range

The input has at most eight F32 coordinates. `scaled_word` accepts only finite
values in $[-4,4]$ that are exact multiples of $2^{-26}$. It returns their exact
integers $z=2^{26}x$, with $|z|\le2^{28}$, or a distinct rejection sentinel
$2^{40}$. Zero of either sign is accepted as an ordinary fixed coordinate.

The two mutable **base** magnitudes lie in $[1/8,4]$, and their indices satisfy
$0\le u<v<n$. The raw unsigned F32 words are varied by offsets from $-r$ to
$r$, where $r\le4$. These offsets cannot cross a sign boundary or overflow a
32-bit word. Candidate values below the mutable base's $1/8$ threshold are
permitted if they satisfy the ordinary lattice domain. A candidate above 4,
nonfinite, or off the lattice is excluded. This API is a precisely specified
raw-word neighborhood and does not promise generic `nextafter` semantics at
signed zero or every exponent boundary.

The following bounds cover every intermediate that enters arithmetic after
validation:

| Quantity | Bound |
|---|---:|
| Squared norm $\sum z_j^2$ | $8\cdot2^{56}=2^{59}$ |
| Changed-coordinate difference | $2^{29}$ |
| Squared distance, at most two coordinates | $2\cdot2^{58}=2^{59}$ |
| Linear dot product, at most eight coefficients of magnitude 8 | $2^{34}$ |
| Decoded target magnitude | $2^{34}$ |
| Visited/feasible count | 81 |
| Raw mutable word plus offset | strictly between 0 and $2^{32}-1$ |

All fit in signed i64. The sentinel is checked before squaring or using a
candidate in a dot product. All original coordinates are validated before any
candidate enumeration. The high-byte checks precede 64-bit budget/target reads,
so even invalid encodings cannot make the helper overflow before rejection.
Division/remainder occur only on nonnegative byte-encoding or mantissa values.

The budget integer is in units $2^{-52}$. For an arbitrary nonnegative rational
budget $B$, supplying $\lfloor 2^{52}B\rfloor$ is exactly equivalent on this
lattice because every squared norm is an integer multiple of $2^{-52}$.

## Completeness and deterministic choice

The nested loops visit each offset pair in $[-r,r]^2$ exactly once. For each
candidate, the native program evaluates the full active norm and all active
equalities in exact integers. A candidate is feasible exactly when its domain,
norm and equalities pass. No host-provided feasibility bit is consumed.

The maintained best tuple is

$$\left(\sum_jz_j^2,\sum_j(z_j-z_j^0)^2,w_u,w_v\right),$$

ordered lexicographically. Induction on the number of visited candidates shows
that the retained candidate is the minimum among feasible candidates seen so
far: the first feasible candidate initializes the tuple; every subsequent
candidate replaces it if and only if its tuple is smaller. At termination the
entire finite family has been visited. Since $u<v$ and all other words are
unchanged, the last two tie-break fields also give the complete word-vector
lexicographic order.

Status 0 therefore identifies an exact optimum **within this finite family**.
Status 6 establishes only that this finite family has no feasible element.
Neither establishes global optimality or infeasibility over arbitrary real
weights, unrestricted F32 values, larger masks, or nonlinear model objectives.

On invalid input, statuses 1–3 return before any output write. Status 6 writes
zero norm/distance, complete counts and the original word vector; callers must
not treat it as an admitted candidate. Status 0 writes the selected full eight
words, including bitwise preservation of all unedited/inactive words.

## Qualified compilation and execution

Two independent HIA object emissions and native links produced identical object,
machine-text and shared-object hashes. The external `cc` command links the HIA
machine-code object; it is not a C code-generation path. The compiler's build
record distinguishes direct machine-code emission from unproved backend
refinement, whole-language soundness and self-hosting claims.

The implementation ran 285 fixed qualification cases, visiting 6591 candidates,
against an independent full `Fraction` enumeration. All returned status,
objective, counts and complete chosen words matched. The cases retain malformed
domains, empty feasible sets, norm limits, off-grid words, two tie-break cases,
and the serialized-library repair. Actual ABI calls reject overlapping buffers
and an oversized borrowed extent. A wrong external build hash is rejected before
loading the shared object.

This is finite implementation qualification and a source-level range/loop
argument, not a proof that the compiler preserves every source program.
