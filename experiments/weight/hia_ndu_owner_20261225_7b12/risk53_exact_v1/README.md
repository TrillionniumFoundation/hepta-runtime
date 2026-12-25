# Exact rational fallback for the retained 396-row risk profile

This package closes the first-world numerical decision gap with an actual HIA operator: **365 existing Q32 certificates plus 31 exact-rational native decisions cover all 396 frozen rows**, and every action equals the original teacher action. The original 196-word E6 readout remains byte-identical, its persistent owner remains at generation/epoch 0, and no parameter operation is created.

The result is a read-only numerical qualification on an already exposed development world. It supplies no new performance estimate, statistical confidence, weight candidate, or production promotion. The observer's authority is `DENY_ALL`.

## Why a separate fallback was needed

The original `risk53_native_v1` profile correctly abstained on 31 rows. A subsequent exact audit found 20 true ties and 11 positive margins, with the smallest margin `2^-57`. Changing tie-breaking, inventing an epsilon, or selecting only convenient rows would change the contract. The new operator instead compares the original rational scores without rounding and retains the original first-index rule.

The Q32 source profile and its 365/31 result are unchanged. The new profile SHA is `f10beb539eff855d029a48b0022c3e5836ec044ebc1bdcab217c9c6c3afabc77`; the old profile remains `7af38f50f691f1eb079e03b1341b3eee21e973746d451e6ac356c05936c7c568`.

## Implementation and bounded scope

`hia_risk53_exact512_argmax_v1` uses signed numerator magnitudes and positive denominators, each bounded to 512 bits. Sixteen numerical u32 limbs are stored as zero-extended u64 cells because the qualified compiler already supplies u64 buffer operations. Cross-products occupy thirty-two limbs. The u64 multiply-add bound and sign/tie proof are in [ARITHMETIC_PROOF.md](ARITHMETIC_PROOF.md).

All rows and all words are validated before the first output write. Invalid denominators, negative zero, wide limbs, nonzero STOP, illegal masks, reordered indices and duplicate identities are refused atomically. The two scratch products are cleared before a successful return. Fractions may be unreduced: numerical equality, including `1/2 = 2/4`, determines ties.

The native kernel's bounded capacity and the formal workload's qualification scope are distinct:

| Layer | Actual qualification |
| --- | --- |
| Protected native kernel | Up to 512 rows; the maximum-size input was executed in `native_v1` |
| Completed formal VM/native admission | All 31 actual unresolved rows, 32 dense boundary rows, one malformed row; baseline and candidate each run all three cases |
| Persistent owner observer | Exactly the complete fixed set of 31 unresolved rows from the original 396-row observation |
| Large arbitrary owner requests | Not accepted by this fixed-source observer; no automatic extension or batch retry is implemented |

A 512-row formal VM attempt reached the existing 10M-step limit before any native call. That failure is retained. The completed admission did not increase the VM limit. The 512-row native result must not be described as a completed 512-row formal VM admission.

## Evidence linkage

`SourceEvidence` checks the complete source bundle, old report, captured input, actual retained output, scientific identities and the original read-only owner. It rebuilds the old Q32 input exactly and checks all 1,453 legal rational scores against the returned intervals. Every legal continuation value is also numerically equal to the saved teacher-normalized value. Digests identify the evidence; they do not replace these numerical checks.

`ExactObserver` derives the full unresolved set from that retained output. Caller-supplied row subsets, replacement scores or an `accepted` flag are not accepted. The native request binds the source descriptor, source profile, objective, law, dataset, model, evaluator, physical owner and exact code lease. The returned retained bytes must match the exact reference, and the complete merged action stream must match the original teacher stream.

The final stream SHA is `9fd45bd81c1b25437a75822fa63c5bfb3cad11a19e8ef8e1aa52577b5301af15`. The unchanged readout is 1,568 bytes, SHA `f51f30195db1ed5d3fe5cc9903889ae67948ae2c33e58be3a71048ff49ee0033`.

## Actual qualification and retained failures

| Record | Actual native calls | Result |
| --- | ---: | --- |
| Smoke | 1 | An unreduced rational tie chooses the first legal index |
| Native matrix | 53 | 522 valid rows, 1,793 comparisons and 43 atomic refusals; includes 512-row maximum and seeded signed inputs |
| Source preparation | 0 | Original retained buffers and all 1,453 legal-score enclosures checked |
| First formal attempt | 0 | Inline artifact exceeded the existing 64 KiB interface limit; switched to the existing bounded path-artifact API |
| Second formal attempt | 0 | Reference VM exceeded 10M steps on the 512-row case; original failure retained and its zero-native result reconciled from official artifacts |
| Completed admission and owner | 7 | Six formal admission calls and one 31-row owner invocation; 124 actual fallback comparisons |
| **Total** | **61** | Failed attempts included; no new model, DP, training or weight mutation |

The successful owner qualification made 16 official worker calls. Eleven counterexamples were rejected before any new native invocation or artifact read: changed owner/profile/source/lease/output identity, stale generation, partial row requests, a caller acceptance flag, another persistent database, a constructor binding mismatch and in-memory score corruption. The code lease was released after confirmed completion. The original owner database has zero operations, no reservation and no pending stage.

The failed formal VM attempt was initially recorded with a conservative native-count interval. `reconcile_admission.py` then read the completed original worker reply and its pinned evaluation, measurements and cost ledger: baseline and candidate native runs are absent, native child time is zero, and the reference process terminated after the step-budget refusal. The reconciliation records **zero native calls** without rewriting the original failed record or retrying that context.

Recorded CPU and wall totals, including both failed attempts, are in [publish/COSTS.json](publish/COSTS.json). These totals cover instrumented scripts only. Agent reasoning, external model cost and uninstrumented source inspection are not asserted to be zero or fully accounted. There is no compute-benefit claim.

## Compiler and review scope

The compiler snapshot is `TrillionniumFoundation/Hepta` commit `62649f3b05e84ef1309837de52958ca6df8fb923`. The exact source is 52,764 bytes with SHA `17510402124848e84f4896a145fb8a1c2120451a47d5e971c5f5c1429346070d`; the emitted ELF is 67,072 bytes with SHA `7ea81a831e8203ef0616724f125e4632e375119021fc65879591a58eac278b6e`.

Official admission checks core validity, re-emission identity, expected return behavior and complete external buffers on the frozen workload. The encoding receipt explicitly does not prove independent Core-to-machine refinement or universal language safety. The arithmetic proof and finite executions do not remove those stated assumptions.

A separate mathematical reviewer inspected multiplication carry bounds, untouched final-carry cells, positive-denominator cross-products, sign handling and strict ties without running new native calls. The review is retained with its original receipt digest. The internal negative/negative helper branch is mathematically reviewed but is unreachable through this public argmax, whose running best begins at STOP zero; no runtime coverage of that branch is claimed.

## Reproduction and retained data

Public source includes the complete HIA generator, semantic contract, native harness, source adapter, owner observer and qualification scripts. It reuses the frozen sibling `risk53_native_v1` builder and protected ABI, and the unchanged `revision2` owner/official worker adapter. The local compiler copy is excluded; restore the exact compiler snapshot and verify its supplied manifest before execution.

Run synthetic qualification with fresh output directories:

```sh
python -B qualify_exact.py --compiler /authorized/Hepta-62649 \
  --compiler-identity /authorized/COMPILER_62649_OWNER_IDENTITY.json \
  --output /isolated/exact-qualification --build /isolated/exact-build
```

The owner harness additionally requires the authorized original source bundle, captured Q32 buffers/artifact store and two original persistent databases. `qualify_owner.py --help` lists its separate compiler, R2, runtime, source-private and output roots. It refuses different source hashes and opens original parameter databases read-only. A public reader can reproduce synthetic qualification without these private scientific artifacts; reproducing the actual-source linkage requires authorized access to them.

The allowlist contains new source, the generated HIA program, profile, arithmetic proof, aggregate receipts and hashes. It excludes model bodies, exact per-state score vectors, native buffers, compiler copies, databases, invocation capabilities and native stores. Prior publication manifests remain unchanged. This package neither edits production parameters nor closes any unrelated cloud resource ownership state.
