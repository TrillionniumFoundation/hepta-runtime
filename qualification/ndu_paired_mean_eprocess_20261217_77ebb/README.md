# Future paired-mean NDU e-process — arithmetic qualification

This is a **new, isolated research protocol component**. It has not re-evaluated
or admitted any checkpoint, changed the existing Hoeffding kernel, or changed
production. Its source algorithm is proved below and its HIA implementation was
actually compiled to and executed as an x86-64 ELF.

The recorded native execution validates this arithmetic implementation. It does
not implement an authenticated episode stream, alpha-slot ledger, model-quality
decision service, or deployed HeptaRuntime MCP handler.

## Loader identity follow-up

The arithmetic results below and the retained `MANIFEST.json`, build receipts
and qualification JSON files belong to the original source snapshot
[`4c68a0c961904d57d6d3366e8f9126486b28594e`](https://github.com/TrillionniumFoundation/hepta-runtime/commit/4c68a0c961904d57d6d3366e8f9126486b28594e).
The current loader has a separate immutable-image identity fix, with 21 loader
regressions passing on each of two existing Python interpreters. The original
68,264 arithmetic calls were not rerun or reassigned to this changed loader.
See [LOADER_IDENTITY_FOLLOWUP.md](LOADER_IDENTITY_FOLLOWUP.md) and
[LOADER_IDENTITY_VERIFICATION.json](LOADER_IDENTITY_VERIFICATION.json) for the
two retained counterexamples, exact source identities, resource lifetime and
Linux/glibc trust boundary. Validate the historical manifest against its original
commit; it is deliberately preserved rather than regenerated for this follow-up.

## Formula and fixed convention

For integer B in 1..4096, G in 0..B, k>=0, m>=1, k+m<=49:

- C=2^k, T=2^(k+m), CAP=T+1.
- A complete paired episode supplies integer q in [-B,B].
- S0=C; next=min(CAP, floor(S*(B+q)/(B+G))).
- **Accept at the first S>=T.** Zero capital is permanent bankruptcy.

Under E[q_i | previous history]<=G, this nonnegative supermartingale has
P(ever accept)<=2^-m. Preallocated slots
m_j=b+ceil(log2(j(j+1))) have summed alpha<=2^-b, subject to the same native
exponent limit. An exhausted slot cannot be restarted without a new budget.

For a bound-certified, complete paired-episode utility difference D and frozen
scale s/margin delta, q=floor(sD), G=ceil(s*delta) conservatively maps the null
E[D|history]<=delta to the tested null. A correlated collection of state rows
does not automatically satisfy these assumptions.

The maximum linear bet is brittle: q=-B causes permanent ruin, and floor can
stall small capital. There is **no uniform power dominance over Hoeffding**.
This is a future alternative requiring pre-freezing, not an automatically
better replacement.

See **PROOF_ZH.md** for the full proof, full-domain bounds, alpha composition,
exact counterexamples, finite-support vertex argument and integration boundary.

## Actual qualification

| Evidence | Observed result |
|---|---|
| Exact adaptive-null finite-domain enumeration | 224 configurations, horizons 0..10 |
| Independent Fraction/integer transitions | 45,308 matches |
| Exact conditional one-step expectations | 74,228 inequalities verified |
| Additional large-boundary transitions | 2,052 matches |
| Recorded raw native differential calls | 68,264 matches: initial 1,354; step 58,590; status 8,320 |
| Python-to-native sequences | 4 sequences executed |
| Strict wrapper rejection fixtures | 10 passed |
| ELF | 13,936 B; SHA-256 b6f403064158f0aa9533c7579471cda9d9899ae1e3ceea7e36bbcbf8aa266aaf |
| Raw native cases | 2,732,551 B; SHA-256 1b8db9d33d7fc859faa9497986e8251be6a032bdadb63023c7abec922665cfb3 |

Finite enumeration and seeded differential cases support implementation
qualification; the general/infinite-time error bound comes from the proof,
not Monte Carlo. No checkpoint quality was measured here.

All 38 actually loaded compiler Python files match the previous HIA gate
qualification by SHA-256. The current observed checkout HEAD is
0ff780faf809fc111aaa89a6531c34a2171e429a, whereas the previous qualification
recorded ab22384161f21cbfd961dedc43ea62a850d7b712. These are distinct repository
heads; the receipt explicitly records both and the loaded-file closure.

BUILD_ATTEMPT_1.json retains the initial pre-compilation authoring failure:
the final 38-module closure was checked before 16 lazy imports occurred.
The corrected driver checks all 38 pinned files on disk before compiling,
the initial loaded subset, and the final complete loaded closure afterward.
No compiler source was modified.

BUILD_RECEIPT.json is the unaltered emission-time receipt, which correctly
says native_emitted_not_executed. NATIVE_QUALIFICATION.json separately records
the later real calls. Do not rewrite the former receipt to erase that chronology.

## Files and reproduction

- eprocess_reference.py: strict integer and independent Fraction spellings,
  slot alpha calculation, and a first-crossing/ruin path helper.
- eprocess_native.py: SHA-bound local ELF loader and strict Python boundary.
- ndu_eprocess.hepta: three exported scalar functions; UINT64_MAX is the
  disjoint invalid sentinel for initial/step; status uses 0/1/2.
- verify_eprocess.py: deterministic exact null-polytope enumeration and
  proof-related boundary/counterexample checks.
- build_eprocess_native.py: actual direct-backend/ld/ctypes qualification.
- EXACT_VERIFICATION.json and NATIVE_QUALIFICATION.json: recorded results.
- MANIFEST.json: hashes of the public source/evidence set and separately
  identified binary/raw-case artifacts.

From this directory, using a **new** output name (both drivers refuse to replace
an existing result):

~~~bash
python3 -B verify_eprocess.py --output /tmp/eprocess-exact-new.json

python3 -B build_eprocess_native.py \
  --hepta /path/to/Hepta \
  --output /tmp/eprocess-native-new \
  --previous-qualification-zip /path/to/Hepta_WSP_NDU_Gate_20261217.zip
~~~

The previous baseline archive SHA-256 is
93bf6737022936c8b04b43ef06357adcae68c9820d606103599a6c90cadf830b.
The compiler checkout must contain the full source closure recorded in the
native qualification, and its 38 loaded-file hashes must match that baseline.
The build requires Linux x86-64, Python, GNU ld and libc. Python orchestrates
the direct HIA emitter; this does not claim a self-hosted compiler.

The public kernel is stateless. A caller can supply S=T and receive status=1
without proving any observation history. A deployment must add authenticated
candidate/target pins, support bounds, complete nonduplicated episode order,
alpha-slot reservation/consumption and capital continuation before interpreting
a crossing as evidence. This package does not perform that deployment.

