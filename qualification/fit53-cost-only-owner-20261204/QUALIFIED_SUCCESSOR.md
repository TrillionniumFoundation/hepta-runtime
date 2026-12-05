# Qualified HIA / Q32 owner successor

The integrated durable weight owner is now qualified on its exact frozen Rust source. The successor fixes two independent validation gaps: external tests carried an obsolete implementation-source list, and migration coverage compared current main with a historical target snapshot. It also publishes the completed build and registered-MCP receipts. No Rust implementation file or named compiled source changes in this successor.

## Source and executable

| Binding | Exact identity |
| --- | --- |
| HIA source base | `65ece1fa3cdd329edcf8ff8449b7f3f086712ea0` |
| Integration parent | `1e9dbb9999aa6f477376b27a232637ed6430df7e` |
| Frozen build overlay | `62858524121813be3f50f2fb39b2d951ff7958ecf8153769087a101472673b54` |
| Ordered 38-source implementation | `7a9319b85fafafef8cf7e9e00dff2d9759ce35248a958139f5e5e2e091c58072` |
| Complete CLI | `96f2b15d74c0c2c82ada9950a36289a134fa88bc8e7765fff52d9af3030366e9` |
| Build receipt | `a5ee0fdebdae34235ac3da51a64723c278d2a68a691e75b8b636abb238835699` |
| Joined actual MCP qualification | `0b4a81bc12ceea87c85ceec18c0d27bac319455e862d276e347fc2bfd5d6a878` |

The CLI is 83,248,104 bytes, built with pinned Rust 1.95.0, all features and the repository's optimized dev profile (opt-level 1, debug information disabled for this build). This is not a release/LTO qualification. Source, Cargo.lock and executable were checked before and after actual execution. The 38-source digest identifies its declared dependency list; full base/overlay and actual executable bindings remain necessary.

The original Q32 arithmetic core is unchanged. The replay file's only change from the separately qualified scientific core remains the explanatory lint attribute on `NduOutput::Audit`. Its integrated SHA is `e0287351a9b1f48c47cb2b2e202c91c405bfee3867d8390de3f266961f18f439`. The executed Python driver updates only its expected replay SHA from the historical core to this already reviewed file. Its digest is `e6f291533d83e88378dc800f2e06f22888a5b8f44b6e56d27e1a22319da3365c`; the original `4ea32...` driver, exact one-line diff and separate driver seal remain identifiable. This mismatch was found before RPC execution and is not presented as a failed native call.

## Completed native qualification

| Scope | Result |
| --- | --- |
| Pinned formatting, locked offline all-feature lib/tests check, strict Clippy | PASS on the same frozen source |
| Focused native nextest set | 290 PASS; 42.310 seconds of test execution |
| Complete CLI build | PASS; final source and executable pins verified |
| Six-model reference matrix | 27 actual RPCs, 13 cases, PASS |
| Sealed ten-case Q32 matrix | 34 actual RPCs, 16 cases, PASS |
| Independent retained-wire audit | 61 requests, 60 full responses and 29 report cases authenticated, PASS |
| Successor's original external test source | Five active tests PASS; one pre-existing optional PyTorch test remains ignored |
| Migration target reader | Original 22 plus 12 new boundary tests, 34 PASS |

The focused nextest build plus execution took 739.692 seconds; the complete CLI build took 363.302 seconds. The old self-selected 6 GiB build budget caused an actual OOM. Read-only resource checks established that it was not a host limit, and a bounded recovery used 12 GiB, two CPU quota, one Cargo job and one linker thread without changing optimization, source or tests. Observed peak memory was 7,563,706,368 bytes with zero OOM events in that recovery. The previous OOM, setup/lint failures and deliberately canceled opt-level-0 alternative remain retained. The earlier ROG HIA-only v8 job was later reconciled read-only as an OOM cancellation; it was never restarted for this qualification.

The reference matrix verifies five changed networks and refuses its baseline no-op before publication. The Q32 matrix verifies seven changed candidates; three identities are prepublication refusals, not newly recomputed owner value proofs. Each changed Q32 candidate reproduces the original frozen full quality object after removing only `worlds[*].rows`, covering 792 physical states and 5,219 accumulated-cost contexts per comparison across the same two disclosed worlds.

The decisive same-bytes control passes the fixed-reference linear objective while the Q32 objective refuses its 24 strictly negative contexts. Other actual controls cover full F64 candidate/inverse bytes, unchanged original sources, fresh-process completion replay, forbidden caller Audit fields, a real artifact-quota inverse failure followed by sticky same-request recovery, and transplanted completion from another law with a missing inverse. Candidate publication and inverse verification occur inside the retained native owner; the client does not separately issue patch/restore operations.

The independent auditor's first attempt omitted normalization of JSON integer zero to the three Rust `f64` request fields. The original failure is retained. Its second version changes only that typed codec and output path; it rechecks existing bytes with zero new RPCs, model forwards, edits or optimizer calls. One legacy tools/list response retained only names/cursor, so its original full response hash cannot be reconstructed from that body. Deliberately corrupted/missing negative-control artifacts remain explicit; original pre-control bytes are retained separately. Retrospective readback does not prove uninterrupted custody between execution and audit.

## Two validation fixes

### Independent external implementation identity

The full-policy fixture in `tests/weight_forward_external.rs` independently hashes an explicit source list. It still had the old 16 entries after the owner expanded to 38. The successor adds the 22 reviewed entries in their declared order. All six original test bodies, positive behavior, bad-direction refusal and complete restoration assertions remain unchanged. Expected identity is not taken from the runtime reply.

The original source file was compiled as a small standalone Cargo test crate against the already qualified complete CLI, then run with pinned nextest. It produced five active passes and the same pre-existing optional PyTorch ignore. No dependency installation or new skip was added to manufacture six passes. The executed driver manifest/lock, exact original and modified test hashes, command log and scope are retained. This focused validation is not claimed as a complete hepta-runtime test suite.

The original PR388 full CI remains a failure: 2,903 passed, two stale-list failures, 50 skipped. The original PR391 exact-head CI also remains a failure: 3,363 passed, the same two stale-list failures, 59 skipped. Their original full logs and hashes are retained. Successor GitHub exact-head and prospective-merge checks are separate validations; local focused success does not relabel either old failure.

### Explicit current-main source epoch

`native/migration.json` and `native/migration_target.json` remain unchanged. Their historical target `d3d75c30719db966b004756f610007a7c723729e` continues to bind old comparison/proof scope. No historical canonical or SDK proof is resealed.

The required Coverage workflow originally checked source identity, historical handler inventory and unqualified status; it did not execute or authenticate behavioral proofs. It now explicitly requests `--current-production`, which preserves the frozen-target check, historical checkout checks and all `not_ported` restrictions, then loads `native/migration_current_epoch.json` and its independently SHA-bound current snapshot.

The current snapshot identifies main `0d6496483b0119bc8a55ee08779ac4e4d4ec0366`, tree `d6b9a47719781b41a9660420ba44b2311b9ef63f`, with 476 source/dependency files and 136 handlers. Its independent checkout must match real Git HEAD, full tree, src tree, tracked closure, working bytes and modes. Replacement objects are disabled. Missing epoch data cannot silently fall back. The original no-flag path still rejects the three changed current-main files against the old target, and that refusal is retained.

New coverage reports retain the frozen target identity and explicitly report `behavior_evidence_transferred=false`, zero qualified production handlers and all behavior/deployment flags false. `--require-complete` still exits 2. The parent independently reviewed the complete code/workflow diff and scope; that review is not represented as a second independent reconstruction of all 476 source files.

## Retention and limits

The repository contains source, compact validation receipts, source manifests and original public CI failures. Actual model parameters, complete wire data and private journal/artifact records remain outside this public repository. Their lossless retained bundle is 2,881,304 bytes, SHA256 `ac802a597ea8af6befa5ec8aaf00b137b0c0f6873ab29a2bcdb5e29d7d0611a7`; its decoded tar stream SHA256 is `01f833797bdf5873c6f8c441917a6b86e60d8f26b1f7f5176c066ab157896d34`. The private independent-review bundle is SHA256 `25d35af92f47daec22b99c9c085efe02dd05abb7e7b34d0983a24162ab37264c`.

No new world draws, model fits, training or optimizer calls were used. These are disclosed-world mechanism regressions, not fresh holdout or market-law evidence. General discounted NDU, cost-adaptive policy optimization, full REA operation parity and production eligibility remain outside this qualification. No merge, live service, training process, production model pointer or trading state is changed. The earlier INTEGRATION_STATUS document is retained as its original publication checkpoint.
