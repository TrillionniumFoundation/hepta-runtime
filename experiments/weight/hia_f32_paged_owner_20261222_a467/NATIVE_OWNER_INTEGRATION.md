# Native control hooks for the paged F32 parameter owner

## Purpose and ownership

This component adds native transition and acceptance checks to the existing PagedF32Owner. Parameter generations, reservations, immutable operation replies, and publication remain in the original SQLite head, versions, and operations tables. Page computation continues through the existing retained code leases and LeasedBackend. The integration introduces no second state database, installed service, profile, or model provider.

The owner publishes parameter-artifact identities within its research namespace. A published owner head does not apply a parameter change to a production model. Results retain production_applied=False, model_quality_admitted=False, and the applicable inference-equivalence boundary.

The implementation and qualification helpers are source artifacts. Actual execution evidence belongs to the original runtime owner and binds the exact source files, admitted native artifacts, leases, callbacks, and invocation records.

## Files and exact source authority

Keep these eight Python files together in the existing experiments/weight/hia_f32_paged_owner_20261222_a467 directory:

| File | Responsibility |
| --- | --- |
| owner_metadata_v2.py | Original SQLite owner with the guarded-finish extension and completed-row preservation |
| paged_owner.py | Original full-object F32 staging, page application, and exact inverse |
| leased_backend.py | Original adapters to retained native execution |
| f32_page.py | Original F32 page wire contract |
| word_patch.py | Original word-contract dependency of the base owner |
| native_owner_integration.py | Native control adapter, typed evidence interfaces, and owner subclass |
| offline_native_owner_harness.py | Nine fixed synthetic engineering cases using real admitted native callbacks |
| root_qualify.py | Owner-supplied plan, source, environment, and postcheck entry |

The unchanged base files and the base metadata owner originate from TrillionniumFoundation/hepta-runtime commit 8851e60101ab33a1418e14145c66c67141036a0f. The base metadata owner blob is 93da3862a34e63e7492cef18dc136f7513df3cda.

NATIVE_OWNER_SOURCE_PINS.json records the eight-file inventory. Its files mapping has the same bytes/sha256 shape consumed by root_qualify.py. This inventory is not an execution result or an independent admission authority. The original owner supplies and verifies its own frozen plan and plan digest before importing and invoking the qualification entry.

## The four base-owner changes

The metadata-owner change preserves the original tables and transaction boundaries:

1. WSP_FINISH_GUARD_HOOK=1 identifies availability of the extension.
2. _guard_finish_locked is a default no-op method.
3. The original _finish calls that guard inside its existing BEGIN IMMEDIATE transaction. A guard may return an already-completed original response; otherwise the original reserved-head comparison and publication continue.
4. _unknown updates only intent or unknown rows. It cannot turn a durably complete operation back into unknown after a COMMIT response is lost.

Default owners keep their existing finish behavior. NativeControlledPagedF32Owner uses the guard to compare the original request text, request hash, phase, and reserved head during recovery. A completion that wins during trusted observation remains the authoritative original response.

## Native control and trusted evidence

NativeControlledPagedF32Owner inherits the original stage and page application. It requires the guarded metadata owner and receives explicit dependencies:

| Dependency | Required role |
| --- | --- |
| backend | Original artifact custody and retained native parameter execution |
| native_control | Admitted transition and acceptance calls with a frozen identity |
| quality_issuer | Complete semantic verification of quality evidence for this exact transaction |
| recovery_issuer | Verification that the original execution scope is closed, all its invocations terminated, and the complete active parent remains valid |

Native and evidence dependencies are absent by default. Missing dependencies do not become permissive fallback decisions.

LeasedNativeControl adapts the existing backend.invoke interface for wsp_transition and wsp_acceptance. Each call has six exact unsigned words. It checks retained admission-artifact content, native return status and termination, lease artifact and generation, and the exact integer result range. Boolean values do not count as integer native returns.

The adapter preserves the supplied admission records and reports that it does not independently recheck their proof semantics. The original runtime authority must admit the native artifacts, complete signatures, code generations, and context budgets. A caller-provided artifact reference is not a substitute for that authority.

QualityIssuer returns a typed VerifiedQuality or VerifiedRejection bound to the complete original transaction. Positive quality evidence supplies five exact metric words with a positive margin and five ordered artifact roles: provenance, numerics, frozen_evaluation, retention, and net_cost. The integration constructs the native acceptance mask only after validating those typed roles and reading their complete retained artifacts.

For a nested-factor representation, the verified numeric-contract identity, digest, and parent effective anchor must match the original tensor binding. An unverified caller accepted flag or evidence mask cannot authorize publication.

VerifiedRejection represents a trusted completed rejection with its own bound evidence artifact. It follows the original exact inverse path rather than inventing a successful acceptance.

## Transaction and observation behavior

| Operation | Original-owner effect | Retained native phase |
| --- | --- | --- |
| Stage | Build a retained candidate; active parent remains unchanged | Proposal phase 1 |
| Accepted decision | Verify complete candidate and publish its artifact in the original SQLite transaction | Intent phase 3 in the durable reply |
| Rejected decision | Apply the original inverse, verify every parent byte, retain complete restoration, and keep the active parent | Intent phase 5 in the durable reply |
| Post-COMMIT observation | Observe the complete original reply/head and call the terminal transition | Separate observation phase 4 or 6 |
| Trusted unresolved recovery | Preserve the original active parent, advance the epoch, clear the original reservation, and complete the original operation | Recovery-origin phase 7; a separate observation can return phase 6 |

observe_control never rewrites the original reply or head. Its result is a separate observation tied to the original reply hash and the observed head. It does not authorize a new parameter effect or certify that no future transaction can start.

Completed stage and decision replies are replayed from the original operation rows before new native/evidence callbacks are needed. Changed content under an existing request key conflicts. Unresolved work retains its reservation and cannot be retried under a new key.

## Recovery boundary

RecoveryIssuer must establish all three ordered roles:

- closed_original_execution_scope;
- complete_invocation_set_terminated;
- complete_active_parent.

One terminated native invocation does not establish that the entire original controller is quiescent. The issuer must bind the original request, original row phase, complete reserved head, active parent, and frozen native-control identity.

recover_original does not replay an inverse or turn missing execution evidence into a successful native return. Its recovery-origin phase is explicit. The guard runs inside the original publication transaction, rechecks the retained request/phase, and lets the original reserved-head comparison protect the final update.

A completed original operation remains replayable. A legacy stage awaiting quality without the native-control binding is refused rather than silently upgraded.

## Fixed offline engineering harness

The harness uses one eight-word, 32-byte synthetic F32 parent. One word changes from 2.0 to 3.0. It has no model, checkpoint, feature input, training loop, or scientific evaluation dataset.

The nine planned cases are:

| Case | Required observation |
| --- | --- |
| native_commit_and_exact_replay | Native acceptance, original publication, separate post-COMMIT observation, and exact replay with no new callbacks |
| strict_rejection_full_parent | Native rejection, original inverse, complete 32-byte parent equality, and terminal observation |
| false_quality_receipt | Unregistered caller flags fail before native acceptance |
| stale_head | A stale complete head fails without new callbacks |
| same_key_changed_request | Changed original content conflicts without new callbacks |
| lost_real_COMMIT_response_and_database_reopen | Exception after actual SQLite COMMIT; a new connection returns the original durable reply with callbacks unavailable |
| unknown_inverse_closed_scope_recovery | Lost inverse return keeps unknown/reservation; a trusted closed-scope fixture permits original-parent recovery without inverse replay |
| noncanonical_native_return | A boolean injected after a real native call is rejected as a noncanonical return |
| legacy_pending_stage_refused | An unbound historical stage cannot become a native-controlled decision |

The fault controls delegate real work before losing a return. They are controlled method/connection observations. They do not qualify machine failure, a physical mid-operation crash, or a general runtime process observer.

OfflineFixtureIssuer and OfflineClosedScopeIssuer are explicitly synthetic harness issuers. Their authority ends at the fixed sequential fixture. They do not provide production metric verification or a general original-process termination observer.

The harness requires assertions enabled and rejects optimized Python execution. It requires the exact OfflineNativeEnvironment and LeasedNativeControl types. Native reference implementations cannot substitute for admitted native callbacks.

## Qualification entry and runtime epoch

root_qualify.qualify is called by the existing owner with a frozen plan path, independently expected plan digest, and an already-admitted OfflineNativeEnvironment. The module has no implicit environment factory.

The entry validates the exact plan schema and fields, OFFLINE_SYNTHETIC_ONLY scope, disabled automatic retry/adoption, the eight actual loaded-source paths and byte hashes, and the supplied native-control/parameter-lease/root bindings. It repeats the source, plan, and binding checks after the suite.

The ROOT_OBSERVED map intentionally fixes a source/runtime epoch: transition core, acceptance core, installed catalog, backend, and worker identities. It is not a general cross-installation qualifier. A different epoch is refused. Do not replace these expectations with values read from the same untrusted plan or silently change them to make an older execution receipt fit new code.

The original owner controls interpreter admission and verifies sources before import. Runtime plan/source checks bind the selected invocation; they do not retroactively admit arbitrary code that has already been imported.

The entry requires nine completed cases. It does not itself assert an aggregate native-call count from a larger qualification workflow, release externally supplied leases, or qualify an MCP service. The caller retains original lease/context/process ownership and records acquisition, termination, release, partial failures, and any wider invocation totals separately.

Execution outputs include source snapshots, the supplied plan, native records, and terminal reports. Keep those owner-specific artifacts in their authorized evidence location. The public integration consists of generic source, this document, and the source inventory.

## Source content pins

| File | Bytes | SHA256 |
| --- | ---: | --- |
| f32_page.py | 2358 | cc45110412e06358388fd82c5de55dc6fdd1481043bc22ca7d08398571c9e69f |
| leased_backend.py | 5828 | e024ac533997b710980238cebb40100cfa9d5291b4e4f9c9bef54773901eaa32 |
| native_owner_integration.py | 28924 | 032acec5bc22e55d044ff2dae9ad8100a76a56858533cfc92178723c8156c080 |
| offline_native_owner_harness.py | 23009 | 4a93e8331c47d86b5aff2a471babe5c8256e4c4afe2758a6ed5372a492e900e6 |
| owner_metadata_v2.py | 14832 | e3f669572517104e94051e6a5e5937ebbc78210f087914704e9cb6a68cc7d470 |
| paged_owner.py | 14606 | a1b9365e8e17bc9af6145a043555275b0fc7d843986015c567f78dee691a4c88 |
| root_qualify.py | 7335 | 6895013a7ff8e1d974d761d0d5ba6ecaca8eee518f0f7bafca17c67192cd5972 |
| word_patch.py | 2111 | 6e08bb380f9a80b3be473ba3c8069eb3b270394e5c1afef182f5de45cc82d62a |

These content pins identify the reviewed implementation. They establish neither a scientific quality improvement nor production adoption.
