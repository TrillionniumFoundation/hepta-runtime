# Native global policy capacity and persistence integration

This change combines the previously qualified 1,024-state admission, the 90-second native construction proof window, and two ordinary persistence fixtures in one Runtime source edition. It retains the existing native checkpoint capture, exact rational constructor, independent verifier, integer session, stable admission, and immutable program transaction.

The earlier fixed 16-world menu is preserved. Seven worlds exceeded its original 512-state structural limit. Two of the nine structurally admitted worlds completed construction but exhausted the shared 30-second capture/construction/proof window. Separate fixed successors qualified those two cases at 90 seconds and the original seven structural refusals at 1,024 states. This edition performs a further integration check on the first of those seven original worlds; it does not replace the original results or introduce a new holdout sample.

## Changes

- Global supplied-program and native-construction admission accept complete graphs with 1 through 1,024 states. The complete graph is still reconstructed internally and checked against the declared count before encoding.
- Native construction has 90 seconds for capture, construction, independent proof, and final source checks. Supplied-program verification retains its 30-second proof window. The owner compensation deadline remains 360 seconds from the same initial start.
- Exact arithmetic, per-phase work limits, curve and network checks, fee rounding, integer policy ties, source authentication, and first-result rules are unchanged. The graph, construction, and verification phases each have their own work budget; no combined eight-million-operation bound is claimed.
- Two anonymous unit fixtures exercise normal `Entry`/`Store` drop and reopen at persisted candidate and inverse stages. They verify complete byte preservation, inverse equality, durable records, and completed replay. Their synthetic `accepted=false` is fixture input, not a dynamic test of production owner adoption.
- The official compatibility ledger refreshes its current server source entry and aggregate source digest. Historical legacy evidence is unchanged.
- The CI workflow adds the exact base branch of this stacked PR to the pull-request trigger. Every job body and validation gate is unchanged.

These global-program capacity changes do not enlarge the separate legacy linear/all-cost cohort domain.

## Actual qualification

| Gate | Result |
| --- | --- |
| Eight build commands | All completed with exit zero; owned children reaped |
| No-default-features library tests | 145 exact test names passed |
| All-features focused library tests | 62 exact test names passed |
| External MCP tests | 2 exact test names passed |
| Test executions / distinct names | 209 / 147; zero retries |
| New ordinary fixtures | Two tests in each library configuration |
| Combined owner integration | One preselected 929-state case qualified |
| Actual baseline encodes / candidate encodes | 929 / 0 |
| Native construction / independent proof | One / one |
| Complete artifact inverse and first result | Read back and verified |

The build took 608.765957634 seconds under the recorded dev/test profile: optimization level zero, debug information zero, 256 code-generation units, no incremental compilation, and no LTO. Reused cache files were copied into independently owned inodes and checked; no earlier test result was inherited. This qualification is separate from normal release-profile CI.

The five-GiB build cgroup reached its memory limit and recorded 7,651 memory-max events, zero OOM events or kills, and 16,056,320 final swap bytes. Host full-memory PSI avg10 reached 0.18%. A successful result does not imply absence of memory pressure or establish an isolated performance benchmark.

The owner integration took 57.153842544 seconds including final evidence. It used an empty dry-session list and preserved the checkpoint bytes. Its owned CLI required TERM followed by KILL after the TERM timeout, then was reaped with exit -9. This is not a graceful EOF result or proof that all descendants were quiescent.

The new ordinary fixtures use internally consistent anonymous bytes and real persistence primitives. They do not load a model or invoke the production owner, send process signals, simulate a power loss, or establish caller-future-drop behavior. Temporary paths and storage nonces may use operating-system randomness; there are no scientific draws.

## Mathematical and authority scope

The Runtime constructs an auxiliary rational policy from one actual captured native graph, verifies the full piecewise-linear certificate and network identity, and publishes exactly the verified members through the existing owned transaction. The checkpoint capture is performed once per invocation; the constructor does not accept caller-generated candidate curves, networks, tables, or external cached scores.

Its utility guarantee is a conditional expectation under the bound graph, probability law, and Q32 fee convention, with continuation under the same certified policy through a complete legal episode. It is not a guarantee for every realized path. Negative immediate advantages may depend on future continuation; interrupted or rejected sessions do not earn a completed-episode certificate, and there is no stepwise baseline fallback.

This is not a global optimum over arbitrary neural weight space, an optimization of the original checkpoint words, a market-authenticity claim, or a deployment. The separate terminal-row LP experiments are not integrated into this constructor. Restoring a complete artifact inverse does not undo external financial actions or alter live files.

## Source and evidence boundaries

`SOURCE_IDENTITIES.json` contains the exact 28 global-source entries and 30 inherited-source entries used by the compiled implementation. They overlap at one path, for 57 unique identity paths. The new 9,911-byte persistence fixture body is additionally bound by the 788-input qualification manifest; its body is not directly an entry in the 28-source implementation identity.

The official projection has 454 inputs and 444 mapped source rows. The qualified production/source closure in this public tree retains the recorded bytes. The entire published Git tree is a different object from the private 788-input qualification tree because it contains this anonymous documentation and the CI trigger amendment. The two historical private inventory documents remain absent from the public tree; their existence in the private qualification manifest is not a claim that they were reread from this public tree.

The complete private qualification package retains the executable, all build streams, original requests and responses, complete program and journal bytes, and source manifests. Separate historical capsules retain prior failures and unknown-launch records. Public files expose hashes, anonymous test expectations, and bounded outcome summaries; they do not contain private checkpoint or graph data, generated policy members, local machine paths, or private storage links.

The independent retained-byte audit and complete offhost preservation are publication gates. Their final receipts are recorded in `VALIDATION_SUMMARY.json`. A new GitHub workflow result must be read for this new head; results from the earlier base branch are not inherited. The base branch's existing recovery qualification concerns canonical F64 recovery; it does not establish new global-owner publication-crash coverage.

## Public verification

Run `python3 qualification/native-capacity-persistence-20261206/verify_public.py` from a checkout.

The verifier checks the declared public file bytes, both ordered source-identity domains, the exact test-name sets, the anonymous admission and persistence expectations, and the narrow CI trigger contract. It does not compile Rust, execute a model or owner, rerun the private audit, or qualify new CI.
