# Complete original-GEN native numerical chain: exact PASS

The new complete native executable matches the original pinned NumPy reference at every compared F64 word on all five original parents and all 160 original GEN supplied-state lists. The previous 2,710 Belief-score mismatches are gone. No numerical tolerance, historical gate, original model weight or data split changed.

| Stage | Compared F64 words | Unequal words |
|---|---:|---:|
| X85 semantic state input | 6,151,790 | 0 |
| z48 affine preactivation | 3,473,952 | 0 |
| H49 hidden vector, including bias | 3,546,326 | 0 |
| Four complete head logits | 289,496 | 0 |
| All six action scores | 434,244 | 0 |
| Total | 13,895,808 | 0 |

Parents 11, 23, 37, 53 and 71 contribute respectively 12,839, 13,565, 16,352, 14,413 and 15,205 states, exactly 32 unique original worlds and graph identities each. All 72,374 state-word identities, original GEN ordering, unchanged complete 4x49 head hashes and old-request hashes (apart from the deliberately new profile) are checked. This covers the original GEN subset, not every hidden-archive row or a fresh domain.

## Causal repair and source scope

The earlier complete native observation already matched X85, z48, H49 and all four logits. Only the two Belief scores differed in 1,355 states. The remaining cause was the host scalar exp path, which differs from NumPy's selected SVML vector implementation. A separate new native clipped-exp primitive transcribed the original table and FMA sequence. Its first directed-rounding FMA was replaced by an exact binary64-dyadic integer floor. That primitive first passed 99,126 fixed public controls, then all 72,374 already sealed original Belief logits.

This final integration retains the entire native semantic core and existing X/z/tanh/H/head operations byte-for-byte. Its only readout arithmetic change obtains Belief from the qualified clipped-exp primitive. The complete source difference is included in SOURCE_DERIVATION.json. It then executes one native pass per original state batch and compares every output with the previously sealed references. There is no new Python encoder, hidden/head forward, unary call, graph generation, Bellman calculation, action selection, gradient update, optimizer step or weight write.

The package retains the original same-z diagnostic code unchanged; its output words are checked against the previous complete observation. That reuse is accounted for as 6,947,904 fused and 6,947,904 unfused tanh evaluations, including the native path and separate diagnostic path. The new experiment uses 72,374 native hidden and head forwards and 72,374 clipped-exp evaluations. It is numerical compatibility evidence, not a model-quality improvement.

## Frozen identities and complete evidence

Native source: `c53c79c0e5b94b92cd51857bd7a7bdc2d456430a` on `qualification/renewal-allgen-exp-f64-20261130`, repository TrillionniumFoundation/hepta-runtime. GitHub Actions run 46356647099 builds with Rust 1.95, verifies 47 source pins, and passes fmt, locked release build, Clippy and the inherited three boundary tests. ELF SHA256 is `e8dfcfc0f1ca9369f06666a063e91186aad773a3c9bc4e0d49f9e3ed578a3a84`. An earlier formatting-only failure is retained; only a longer crate-name import needed line wrapping, and no arithmetic or model computation occurred in that failed build.

The actual driver, full reference index and protocol were frozen before execution at `cf8ce253b7883386d9f54b373aeacdbe5d01f8a3` on independent branch `qualification/renewal-allgen-exp-observed-20261130`. Protocol SHA256: `814ce255013b181d6bd67dcb55faf2bd6b2dc9ddcbc41127281b2e69d34adaf5`. Complete result SHA256: `5ae51b6f11efe1d4b254154184500e4fba11d7fa37f1b213da279d7721701ccf`.

All 160 complete native stdout responses are saved losslessly as gzip, totaling 109,638,884 bytes; each compressed and decompressed hash is retained. `REFERENCE_INDEX.json` binds every original sealed reference. Those references reside in the previously archived complete evidence `Hepta_AllGEN_F64_Observable_20261130.zip` (68,737,569 bytes; SHA256 `ef71748caa9eb0eee7b55d2d47d3a2de924ec2c08d92cb9a2e8153a65ce6658a`). The exp derivation and public/unary qualification are in `Hepta_Exp_Compat_20261130.zip` (9,913,409 bytes; SHA256 `aba02bb0771eb346c644b39b82d12b7b43c6d6ff75fb321e549f1ca1a50e615f`). These are named evidence dependencies, not silently recreated references.

Independent readback decompresses every native response, checks all state identities and every one of the 13,895,808 output words against the sealed references. It passes with zero differences and no model or unary calls. Its receipt is INDEPENDENT_READBACK.json.

## Observed cost and remaining scope

This final native integration took 14.75573952600098 seconds wall and 14.662072 seconds total child CPU (12.613497 user + 2.048575 system), including waited native children and complete response storage; peak child RSS was 88,736 KiB. Independent byte readback took 5.590397756997845 seconds wall and 5.575174 CPU. The native build/check steps took 36.273995579 seconds excluding compiler setup, whose complete job log is retained. These costs are separate from the previous 23.505384035001043-second complete observation and the 0.6185065419995226-second unary qualification. An older interrupted attempt has UNKNOWN state and cost. No exact session-wide total is asserted.

Identical finite scores imply identical smallest-index masked argmax actions on the same masks, and therefore identical mathematical policy values on the same graph. They do not establish a separate native graph constructor's edges, endpoint payoffs, exact-envelope identity or production adapter. ACTION_VALUE_INHERITANCE.md maps every original PR215 acceptance component to the precise logical implication and remaining evidence. Nothing in this result replays old PR220 or recovers its missing historical artifact.
