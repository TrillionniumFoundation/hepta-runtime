# Exact512 bounded rational ordering

## What is proved

The public HIA function `hia_risk53_exact512_argmax_v1` compares six supplied rational scores under the original six-action mask and first-index tie rule. This argument concerns bounded arithmetic and linkage to the retained first-world evidence. It does not establish stochastic NDU optimality, training improvement, generalization, or validity of arbitrary scientific inputs.

`generate_exact_hia.py` emits the native program. `exact_contract.py` provides the reference. Actual retained HIA invocations supply the qualification results. Python checks their returned bytes against independent `Fraction` computations; Python does not supply the native choice.

## Domain and memory

Let `B = 2^32`. A magnitude consists of sixteen base-`B` limbs and lies in `[0,B^16-1]`. Each numerical limb occupies an eight-byte little-endian u64 cell; all high 32 bits must be zero. This uses the qualified compiler's existing buffer operations, rather than a packed four-byte representation.

A rational has sign 0 or 1, sixteen numerator-magnitude cells and sixteen positive-denominator cells. Negative zero is refused. Fractions may be unreduced. STOP must have zero numerator and any allowed positive denominator, hence exact value zero.

Both source rows and supplied rows are bounded by 512. Source indices increase strictly and remain in range. Legal masks are 51, 55 or 59 before tick 6, and 49 at tick 6. STOP is always legal. Duplicate state-fee digests are independently refused.

Input: 384-byte header plus 1,648 bytes per row. Output: 384-byte header plus 80 bytes per row and 512 scratch bytes. Maximum sizes are 844,160 and 41,856 bytes, below the existing 1 MiB foreign-buffer bound. All offset arithmetic fits these extents. Ownership and non-overlap come from the protected foreign-buffer API; the arithmetic proof does not establish alias safety itself.

## Exact multiplication

The helper first zeroes all thirty-two product limbs. For outer index `i` and inner index `j`, it computes:

```
total = left[i] * right[j] + destination[i+j] + carry
destination[i+j] = total mod B
carry = floor(total / B)
```

Each incoming factor, destination limb and carry lies in `[0,B-1]`. Therefore

`total <= (B-1)^2 + (B-1) + (B-1) = B^2-1 = 2^64-1`.

The product and both intermediate additions are nonnegative and no larger than this bound. Checked u64 operations cannot overflow. The new limb and carry are again at most `B-1`, closing the induction.

After an inner loop, the remaining carry is assigned to cell `i+16`. Earlier outer iterations have written at most cell `i+15`; the current cell is still zero. Assignment therefore retains the complete product. The final outer iteration writes cell 31. The grade-school multiplication invariant gives the exact 1,024-bit product without truncation.

## Signed comparison and the first-index rule

For equal signs, the two native products are `|n_left|*d_right` and `|n_right|*d_left`. Positive denominators justify cross multiplication. The helper compares product cells from index 31 down to zero. The first unequal cell decides the unsigned magnitude order. Negative numerators reverse that order. Equality returns false for strict greater, including differently encoded equal values such as `1/2` and `2/4`.

For unequal signs, the nonnegative value wins. The prohibition of negative zero makes this direct branch valid. The public argmax begins with STOP at index zero, visits actions 1 through 5 in order, skips masked actions, and changes the winner only on strict greater. The winner after each visit is consequently the smallest index attaining the maximum legal value visited so far. This proves the original first-index rule without epsilon, clipping or rounding.

STOP ensures the running maximum is nonnegative. Although the general helper includes the correct negative/negative branch, that branch is not reachable through this public argmax. Runtime qualification does not claim coverage of that branch. Negative legal candidates are exercised against the nonnegative current winner.

## Atomic validation and deterministic bounds

The entry function checks the entire header, all row identities, all masks, every sign and every limb before its first output store. A malformed final row therefore cannot leave an apparently valid prefix in the output. The 43 raw-wire rejection cases verify the full initial output fill remains unchanged, including the final-row case. Successful execution clears both scratch products before returning.

At most five comparisons occur per row. Each equal-sign comparison uses two fixed 16-by-16 multiplies and a 32-cell descending comparison. Identity deduplication uses a finite quadratic scan over at most 512 rows. These are explicit algorithmic bounds, not a claim that every execution fits an arbitrary external VM budget.

The retained formal 512-row attempt hit the existing reference VM's 10,000,000-step limit before native execution. The completed formal admission uses every actual unresolved row and a separately frozen 32-row dense boundary case, within the unchanged limit. Independent protected native qualification still executes the full 512-row boundary. The failed attempt remains part of the cost and failure record; its formal workload was not complete.

## Numerical source equality and the complete merge

`SourceEvidence` opens the original parameter database read-only and checks its persisted owner identity and complete 196-word readout. It retrieves the actual previously captured Q32 input and output from their original artifact store and verifies their exact pins. It reconstructs the old Q32 input from every frozen fee-augmented source row and compares bytes with the retained input. No new old-profile native call occurs.

For all 1,453 legal scores of the complete 396-row source, exact rational computation verifies containment in the previously returned Q32 interval. Every legal continuation score is also numerically equal to its frozen teacher-normalized rational. This is a numerical equality check; matching scientific hashes alone is not used as a replacement for it.

The old output identifies precisely 31 unresolved indices. The native exact request is constructed from all of these indices in increasing order. The observer does not accept caller-supplied row subsets or scores. It verifies the retained new input/output, native artifact and generation, returned indices and all resulting actions. It preserves the 365 prior certificates and fills exactly the 31 unresolved positions. The merged 396 actions must equal the original teacher-action stream.

The 20 exact ties and 11 positive gaps down to `2^-57` explain why the old Q32 profile could abstain correctly. The exact fallback does not revise those interval results. It adds a separate exact-rational certificate for the same already exposed world.

## Trust boundary

Source identity, code lease and physical parameter owner are bound separately. Tampered requests, stale heads, foreign databases and changed in-memory scores are refused before native execution or artifact reads. The original owner is rechecked after execution, has zero operations and retains its complete original readout.

The compiler receipt establishes its stated core-admission and same-implementation encoding checks. It is not an independent proof of Core-to-machine refinement, all HIA semantics, the Python checker, loader, FFI or hardware. The arithmetic proof plus retained finite executions are reported with that limitation. The new observer has `DENY_ALL` authority and cannot authorize a weight edit or production promotion.
