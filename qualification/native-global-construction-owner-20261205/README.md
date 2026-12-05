# Native global gain construction and owned roundtrip

This edition adds a native constructor and a source-bound owner for a cost-dependent auxiliary policy. The constructor starts from the authenticated checkpoint, fixed reference law and complete native state graph. Rust computes the baseline value bounds, global gain curves, rational network weights and the Q32 decision table. The independent verifier checks the generated program before immutable publication and a complete baseline-artifact inverse.

The original encoder's parameter words are unchanged. The generated auxiliary network and state/cost controller form a different policy architecture. This is a bounded constructor for the admitted finite graph and law, not an optimizer over arbitrary neural-network weight spaces.

## Registered operations

| Tool | Accepted input | Native behavior |
| --- | --- | --- |
| `weight_global_program_roundtrip` | Source identities and three existing bounded program members | Rebuild the native graph, prove certificate/network/table consistency, run requested sandbox sessions, publish owned artifacts and verify the complete inverse |
| `weight_global_program_construct_roundtrip` | Source identities, expected complete state count, provenance labels and optional sandbox sessions | Capture the baseline graph once, construct all three program members internally, independently verify them, then perform the same owned publication and inverse |

The construction request rejects caller-provided candidate graphs, hidden states, curves, weights, tables, solver bases, authority flags and budgets. Historical graph/proof digests are provenance labels; they do not establish authority. The actual graph, legal actions, scores and baseline actions come from the native encoder under descriptor-bound source verification.

The compiled implementation identity covers 28 named inputs and the inherited 30-input policy-owner identity. `SOURCE_IDENTITIES.json` contains the exact public file digests and order. A new binary must report its own implementation identity; an older source edition's transaction result is not transferable by substituting a hash.

## Mathematical contract

Let `S = 2^32`, and let the additional integer cost be `q`, representing the normalized cost `C = q/S`. Every nonnegative native F64 fee is individually converted by exact round-to-nearest, ties-to-even into Q32. The reward is the realized terminal outcome clipped after cost, with unit discount and bounds [-1, 1]. The additional cost is not inserted into the checkpoint features, transition law, legal-action mask or baseline policy.

The constructor performs reverse-DAG exact rational dynamic programming. It constructs lower and upper baseline values, lower advantage plus certified future gain, and an optimistic value bound. Distinct probability minimizations retain their separate uncertainty choices. The checker independently reconstructs the recurrences and validates all affine cells, the rational network's function on every cell, and complete integer decision coverage. A network digest alone cannot establish functional equality.

The generated controller selects the smallest action ID among positive equal maxima; a zero maximum selects the baseline action. Q32 costs at or beyond `2S` use the proved absorbing tail. Session state, pending action, branch occurrence, next state and cost updates are internally bound. Callers supply only the observation occurrence. A later action group may use a full-row occurrence index from 3 through 8; the session still checks that the chosen edge belongs to its pending action.

The guarantee concerns conditional expected utility under the bound graph and law for a complete legal episode. Some locally negative advantages are compensated by certified successor gains. Switching to the baseline halfway through such an episode is not a valid fallback. An unknown observation or interrupted episode is rejected; rejection does not compensate an already executed external trajectory or establish that its promised gain was realized.

## Owner and replay behavior

The owner obtains the shared worker and effect-admission permits before retaining work. It authenticates the source through confined file descriptors and constructs one graph. Capture, construction, proof, final descriptor checks and candidate member readback share one absolute 30-second deadline. Graph, construction and proof each retain their own bounded work counters; their three limits are not one aggregate 8-million-operation limit.

A stable scientific admission derives from the authenticated source, fixed law, world and compiled coverage contract. Changing a proposal, path alias, expected count, provenance label or dry session cannot obtain a fresh journal under that admission. The first complete typed request is claimed before program member reads or model encoding. Full bounded first-failure semantics and completion records are durable.

Completed success is immutable. A later failed revalidation is reported as a failed current invocation, including partial work counters; it cannot append a new first failure to poison the historical success. A subsequent valid identical replay must still match the original semantic completion and artifact bytes.

The inverse restores the complete baseline artifact in the owned immutable store. It does not write the live checkpoint or roll back financial actions. Interrupted recovery is an explicit same-request compensation path that can publish previously absent owned artifacts, but always refuses adoption. The separate test-only after-intent crash qualification is not a production failpoint or a cancellation guarantee.

## Bounded scope

| Boundary | Enforced domain |
| --- | --- |
| Graph | One complete graph; 1–512 states; ticks 0–6 |
| Branches | At most 3 per continuation action and 9 in a state's full row |
| Fees | Native F64 words in [0, 1], then individual exact Q32 conversion |
| Request | At most 3 MiB of canonical typed JSON |
| Supplied program | At most 8 MiB per member, 16 MiB for the three inputs |
| Arithmetic | Canonical retained rationals up to 4096 bits; explicitly bounded temporary products and reductions |
| Work | At most 8,000,000 charges and 65,536 materialized segments per phase |
| Network | At most 4096 hidden units and 32,768 sparse output weights |
| Sandbox | At most 16 requested sessions; no external observation authentication or trading |
| Owned store | At most 32 entries and 256 MiB, with per-member and bundle bounds |

Limits reject the request rather than dropping states or changing the mathematical problem. This profile does not inherit the larger cohort contract of the earlier fixed-policy all-cost guard.

## Validation preserved for this source edition

The bounded full Runtime build executed all 142 focused no-default tests, 59 focused all-feature tests and two external MCP regressions, plus both Clippy configurations, formatting and the CLI build. All eight commands succeeded with retries disabled. This was the declared dev/test `opt-level=0` build, not a normal-release CI result. Its cgroup reached the 5 GiB limit without an OOM; resource pressure and prior failed editions remain in the private evidence.

The fixed real-input stdio menu completed 239 checks, 15 tool calls and 19 RPCs. Three complete 312-state baseline captures, three native constructions and three independent proofs executed: 936 baseline encodes and zero candidate encodes. The menu covered initial construction, the specified post-proof missing-member failure, restoration of the original fixture inode, identical successful replay, source/schema refusals and wrong-count first-result retention. No new sample or optimization target was selected.

The fixture rename/restore belongs to the qualification harness and is separate from the owner's inverse. Direct runtime child cleanup used termination followed by SIGKILL and reap; it is not described as graceful EOF or descendant quiescence. Raw checkpoints, graphs, program weights, private paths, runtime transcripts and archive access links are intentionally absent from this public projection.

`VALIDATION_SUMMARY.json` binds the compact claims to the preserved original result and archive hashes. Its numerical counts are historical execution observations, not benchmarks or universal success claims. New exact-head and prospective-merge CI must qualify this publication; old PR407's status is not reused.

## Public verification

Run:

```sh
python3 -B qualification/native-global-construction-owner-20261205/verify_public.py
```

This performs public-file and compiled-source identity checks plus small anonymous rational controls. It does not rerun private model data, prove a new graph, invoke an owner, compile Rust or certify CI. The Rust controls are part of the normal isolated nextest suite.

The official REA ledger refresh changes only four current source-file entries and their aggregate manifest digest relative to PR407. Historical observations and mapped tool claims are unchanged; the new global profile is not assigned historical REA coverage. Earlier qualification manifests remain historical source projections and should be checked at their pinned commits.
