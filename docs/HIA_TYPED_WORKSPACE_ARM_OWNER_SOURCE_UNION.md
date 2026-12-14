# Typed workspace transport in the ARM and retained-owner source line

## Status and source boundaries

This is a source-only integration candidate. It has not been compiled or run. No new host process, Worker, permission probe, native producer or protocol campaign was started while preparing it. Formatting and the normal REA mapping refresh remain required before build qualification. Existing qualified or failed runs retain their original source identities.

The source foundation is Runtime `b1107e3427144a38c5a1904c3306fe66c1d1e03e` (tree `2ab25f8cf1845d6239ce9e136e8f2c47ffea3762`). The initial union was built on its separate two-test-file repair `bc6b69cf5cfce9f58ba4b332661d587c0d9acc3c`; that repair is also untested. It preserves the original 9b5 failure and corrects only the two c703 empty-vector assertions and ordinary c703 linked-result expectation. The Typed contract and reviewed transport behavior come from Runtime main `71cd458a91e8e963c616c0cbe1512ca48743e53d`. This candidate combines their source interfaces without assigning either parent's qualification to the result.

The two joint-workflow Hepta pins and the integration harness are intentionally unchanged from the parent. Their pinned installation does not yet establish this candidate's expanded default catalog. A matching Hepta source, installed inventory and producer manifest, the combined business harness, and new joint evidence are still required. This branch is not ready for a production profile change or a joint-success claim.

## Closed operator selection

The default build catalog includes the seven optional `typed_scalar_workspace_*` administrator fields: one profile plus exact graph, object and linker manifest path/SHA pairs. All seven must be present together. Manifests must have distinct admitted absolute paths outside mutable state. None-valued fields are omitted from serialization.

The sole Typed profile is `hepta.hia.agent.typed-scalar-workspace-elf.v1`. It admits `core-workspace-json.v1` imports, Core admission and canonical unexecuted ELF delivery. The result binds the selected profile, `x86_64-unknown-linux-gnu`, format `elf`, backend `hia-native-typed-modules`, the verification receipts, and the declared execution and adoption restrictions. It does not grant machine semantics, generated-code execution or slot activation.

Known out-of-scope Typed requests are rejected after schema/catalog admission and before the worker request, owner key and process parameters are constructed. This includes evaluate/adopt/rollback, non-workspace imports or patches, non-Core or non-single-admission verification, a supplied base program, and emission without canonical executable scope and verification receipts. The existing result checks remain byte-identical as a separate defense. Profiles without a Typed selection bypass only this added check and retain their existing admission.

A Typed selection cannot coexist with native helpers, selfhost compiler/delivery/execution, any ARM owner/proof/component selector, or a retained native Worker release. Existing ARM, leaf and shared selections continue through their original branches. No public tool parameter can set an operator manifest, producer, host or authority.

The separately built `c703-native-v1` catalog remains the exact original 237,692 bytes with SHA256 `5fa3f5dd168df0eb4c3017df5326d916da0983ccc70c9ad2f4d862bb9913ca68`. It explicitly rejects the new Typed selection as well as its already unsupported leaf/ARM selections. Setting Cargo `--all-features` does not change the selected build contract.

## Exact catalog and control-flow preservation

The default catalog is copied without modification from the reviewed main source: 330,970 bytes, SHA256 `ecbaecaa9cf622ce7a0c3513a8da9861998176f55c9c45a6bb82b7ff9c22cf29`. Its frozen deployment contract is also copied verbatim (SHA256 `b970b744726afd0f5898f8429f68834f0afd23d49808ad4b0b92c52c14a75e40`). Only the candidate, verify and emit tool objects differ from the prior default catalog; the other eight are identical. The old verify/emit result schemas remain intact as the non-Typed branches.

The actual eleven router descriptions continue to come from the build-selected catalog. This patch does not replace the router with main's fixed description strings.

The retained-owner implementation from `fn pending` through the end of `hia_provider.rs` remains byte-identical to the parent. The original tool/key owner identity, old-binding-first lookup, complete persisted request, JobRecord publication, sole launch, original observation and private terminal-consumer chain are unchanged. The owner, jobs, entry, ledger and terminal source files are untouched. A new Typed selection cannot enter the selected Worker-release path.

The seven default/ARM example configurations change only their catalog pin. This is an explicit catalog-version update: omitted optional fields keep their serialization shape, but an old default catalog pin is not silently accepted or assigned a new request identity.

## Source controls prepared

The original provider and server test file contents remain intact and the new tests are appended. The existing exact-default-catalog assertion and closed workspace-format table are updated for the new default bytes and format.

The additions cover the seven-field grouping, all explicit-null omissions, digest/path restrictions, fixed argv and request identity, caller-field exclusion, exact unexecuted ELF and Core-only result binding, and rejected execute/adopt/rollback success. They retain ordinary admitted positive controls before checking rejection. In the c703 build, the same scenarios first admit valid ordinary inputs and then require the precise Typed-selection refusal; no unsupported profile is fabricated as an admitted request.

The mixed-selector controls retain both ARM targets and all eight hosted/native-owner/proof combinations. They also check the retained Worker-release boundary. These are source tests awaiting compilation and execution; their presence is not evidence of a passed test run.

## Existing normal commands for the next qualification owner

These commands are listed for review and were not run during this source-only integration. Use an isolated checkout and target, retain the original test filters, original deadlines and original skip policy, and capture the exact source before and after.

Formatting and source checks:

```sh
cargo +1.95.0 fmt --all
cargo +1.95.0 fmt --all -- --check
/usr/bin/python3 -B tests/hia_mcp_catalog_tests.py -v
/usr/bin/python3 -B tests/rea_compatibility_ledger_tests.py -v
/usr/bin/python3 -B scripts/rea_compatibility_ledger.py check-mapping
```

Refresh the REA ledger through its normal generator with the already authenticated reference cache before the mapping check. Its command is `scripts/rea_compatibility_ledger.py generate --cache <existing-authenticated-cache>`; a source mapping refresh is not raw-reference reauthentication or parity qualification. Do not alter the 229 OPEN classifications or the qualification flags by hand.

The existing four-mode targeted command is:

```sh
HEPTA_HIA_BUILD_CONTRACT_PROFILE=default cargo +1.95.0 nextest run --locked --offline --all-targets --all-features --test-threads 1 --retries 0 --no-fail-fast -E 'test(hia_) | test(native_jobs) | test(native_job_)'
HEPTA_HIA_BUILD_CONTRACT_PROFILE=default cargo +1.95.0 nextest run --locked --offline --all-targets --no-default-features --test-threads 1 --retries 0 --no-fail-fast -E 'test(hia_) | test(native_jobs) | test(native_job_)'
HEPTA_HIA_BUILD_CONTRACT_PROFILE=c703-native-v1 cargo +1.95.0 nextest run --locked --offline --all-targets --all-features --test-threads 1 --retries 0 --no-fail-fast -E 'test(hia_) | test(native_jobs) | test(native_job_)'
HEPTA_HIA_BUILD_CONTRACT_PROFILE=c703-native-v1 cargo +1.95.0 nextest run --locked --offline --all-targets --no-default-features --test-threads 1 --retries 0 --no-fail-fast -E 'test(hia_) | test(native_jobs) | test(native_job_)'
```

The full repository workflow still requires both unfiltered `cargo nextest run --locked --all-targets` feature configurations, with one test thread, zero retries and `--no-fail-fast`, plus its existing source, release and integration gates. This document does not authorize a different permission setup or a new Worker attempt, and does not mark those gates complete.

The submission-admission successor is based on the source-only union `05dd2b9990d79f446438689b5b540d6f8ab6392f`. Its new controls use schema-valid ordinary requests before requiring the exact Typed pre-submission refusal; they do not manufacture an admitted Typed request for a denied operation. No test or Worker was run for this successor.
