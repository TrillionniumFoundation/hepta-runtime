# Fixed five-graph native tanh intervention: actual result

The diagnostic completed for all five fixed historical graphs, but the original strict numerical gate still passed **0 of 5**.

| Fit | States | Hidden mismatches | Raw-logit mismatches | Six-score words different | Max score ULP | Policy changes |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 11 | 437 | 0 | 0 | 8 | 2 | 0 |
| 23 | 324 | 0 | 0 | 18 | 32 | 0 |
| 37 | 817 | 0 | 0 | 28 | 16 | 0 |
| 53 | 306 | 0 | 0 | 14 | 16 | 0 |
| 71 | 273 | 0 | 0 | 6 | 2 | 0 |

All 105,693 hidden words and 8,628 raw-logit words match the fixed Python reference exactly. Graph identities, initial states, legal actions, positive edges and terminal payoff values also match. The remaining 74 differences occur in terminal score columns; no action changes were observed on these graphs. The zero-tolerance gate was not relaxed.

The frozen scientific change replaces only the native tanh implementation. This result closes the observed hidden/raw-logit discrepancy on these five graphs; it does not prove a full runtime equivalence or improve model quality. The original libc five-graph result remains unchanged.

The actual work is 2,157 native hidden and head evaluations, 103,536 native FMA tanh words plus 103,536 unfused diagnostic words, and five Python cached-head calls covering 2,157 rows. There are no Python hidden passes, policy DPs, gradients, optimizers, candidate edits or new worlds. Complete waited scientific CPU is 0.952095 seconds. Cumulative owner plus scientific CPU is 1.063423 seconds and owner-scope wall time is 1.123857 seconds; the exact startup/import scope is preserved in the receipt.

The original h owner exited 0 with complete capture and confirmed group cleanup. A separate readback verified all 38 ZIP members and byte identity of the result/receipt/ledger. Its later optional NumPy metadata lookup failed; that failure and its cost are retained separately. A subsequent read-only lookup through Python's module loader, without importing NumPy or executing exp, verified the exact extension ELF and its defined `__svml_exp8_ha` symbol. Symbol presence alone does not establish which implementation produced a particular score.

## Evidence

- Frozen [scientific/owner seal](https://github.com/TrillionniumFoundation/hepta-runtime/commit/2efe97daf8fb5dc80ce8994d08036b2e25fe52d1).
- `RESULT.json`: safe scalar and hash projection of the original 22,271-byte result.
- `PROVENANCE.json`: exact original byte commitments, complete archive readback and failure history.
- `ELF_READBACK.json`: safe projection of the bound extension inspection, with no numerical calls.

Raw arrays, checkpoint-derived float words and host locators stay in the private original archive. No production or research model was promoted by this diagnostic.
