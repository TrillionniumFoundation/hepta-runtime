# WSP immutable F32 staging: concrete Runtime integration slice

## Status

This package adds an actual Rust filesystem ModelStore, an operator-private EvidenceResolver and a new explicit MCP handler. It does not modify live training, deployment or trading references. New Rust tests are defined but have not yet executed; no successful native terminal witness is synthesized. Root separately reported the original 30 adapter tests passing in the real crate under Rust 1.95.0, target opt0/CGU16 and the unchanged 6 GiB child / 8 GiB outer caps (actual H 1a27d401c56-10ced-1f724; published commit 6df8af5488b3a7e0b13d9a9a4b5333203cbea4cb). That result does not qualify this new slice.

The author performed no H dispatch, native-image invocation, model inference, training, checkpoint experiment or reference update. The scratch/runtime refresh interrupted unsealed drafts; these Git blobs are the authoritative new frozen source, not a claim of byte equality with the earlier scratch draft.

## Real reused interfaces

The base is hepta-runtime commit 6ca0a2a6dd7404901e49e725b57209ddfa1a4964, tree 8f71f75076a2a2919fe5764446522bbbf4444017. The original 30-test preparer copies six adapter files into src/mcp/wsp_domain_owner, adds the existing rmcp::schemars import and the module line in src/mcp/mod.rs. This patch applies after that preparation, in a NEW workspace.

- weight_artifact::apply_with_roots, restore_with_state and open_pinned_artifact supply the existing immutable safetensors publisher, complete-content verification and true reverse artifact.
- The only added publisher seam, preview_with_roots, uses that same descriptor-bound byte transformer without writing an artifact.
- weight_norm::check_edits supplies exact F32 L2 comparison. The radius is per proposed update, not a global distance from the initial checkpoint and not a quality guarantee.
- OwnerScope is resolved from the existing verified credential middleware. The handler requires authenticated continuity and the configured enforced effect-owner fence. It does not claim ChatGPT-user isolation beyond the credential identity.
- NativeTerminalOutput remains opaque. Verify calls the existing native_receipt_adapter::observe_original for an operator-resolved original ProcessStartParams. It cannot start a new job.

## ModelStore semantics

A private operator profile pins principal, model, initial native artifact ID/full SHA/length, feature pipeline, numerical profile, F32 tensor, allowed indices and exact per-update radius. No public request installs a profile or accepts a host path, command, arbitrary checkpoint or quality boolean. Default configuration has no installed profile.

The independent namespace is state/wsp-staging-models-v1/principal/model. The CURRENT record digest is explicitly a staging commitment, never the HIA 1024-byte state digest. Full u64 generation/epoch/revocation are canonical decimal strings. A real directory flock excludes competing cooperative writers; full handle comparison provides CAS. The next generation is reserved by checked arithmetic before publication. Reversal advances generation, epoch and revocation.

Plan validates all expected source words and computes a complete candidate SHA before an intent is retained. StagedEdit publishes through the existing native publisher and verifies the entire output. PENDING, request, BEFORE, EFFECT, AFTER and DONE records are immutable, bounded private files; CURRENT is the atomic rename commit point. An exact completed key returns a labelled historical receipt plus the present head. A different key cannot replace an unresolved original. A retained Tokio owner holds both admission and the model lock after caller disconnection.

Rollback constructs a new native inverse artifact, verifies its complete SHA and byte count against the saved parent, then commits the new staging head. The original parent and failed candidate remain immutable. A crash-equivalent injected error before/after CURRENT is reconciled using the original key and BEFORE/AFTER; no counter is incremented twice. Partial temporary writes are retained and require explicit reconciliation rather than silent deletion or accumulation.

The filesystem assumption is Linux descriptor/no-follow admission, flock and fsync/rename semantics, with all legitimate writers using the lock. This is not protection against a malicious same-UID administrator, and injected boundary tests are not a power-loss or kernel-crash campaign.

## Native evidence and scope

Evidence bytes are private operator-installed records at state/wsp-staging-evidence-v1/SHA.json. Resolution binds exact profile, principal, staging before record, full candidate SHA, pipeline, numerical profile, original request digest, protocol, qualified-image authority, event, event manifest and expected full native after-state SHA. A public request supplies only the evidence SHA.

Only the existing genuine terminal observer can produce the runtime proof. A successful 1024 return and exact expected native after-state permits phase GateVerified, which means the operator-bound byte-gate result was observed. It does not establish a quality measurement, an NDU optimum, a complete HIA state-store reconstruction, or that a generic successful event was a model-quality verification. The operator must install the exact qualified original-event closure; this slice does not mint that authority.

A genuine refused gate return triggers the same complete inverse artifact path. None, timeout, transport error, incomplete output or mismatched authority preserves the original pending intent; no substitute job is launched. Positive native observation, controller restart with actual native evidence, HTTP credential routing and deployed MCP behavior remain separate integration qualifications.

The existing backend supports safetensors F32/F16/BF16, but this new profile deliberately admits F32 only. It is not the fit53 F64/gzip/196-word planner and cannot claim that planner's complete canonical/gzip restoration or a live pocket4 full-checkpoint quality repair.

## Twelve new tests and remaining execution gate

The twelve definitions exercise real tiny safetensors files and the real publisher/inverse, protected bytes, nonfinite/old-word/radius/window rejection before intent, a competing thread's actual flock, stale handles, exact edit and inverse recovery at five persisted boundaries each, key conflicts, CURRENT/AFTER and artifact tampering, symlinks/hardlinks/permissions, absent authority, wrong-candidate private evidence, a partial temporary file, and real atomic CAS.

They call the lower filesystem owner seam. They do not fabricate an authenticated OwnerScope or successful NativeTerminalOutput. No native/model/network operation is reachable in these test cases. Their passing would close the filesystem behavior test gap only.

run_staging_fs_tests.py is a concrete derivative of the already successful low-memory runner. It retains Rust 1.95.0, offline/locked/all-features/real lib test, target-package opt0/CGU16, debug assertions/overflow checks, CPU affinity, child RLIMITs, parent-death signal, process groups, bounded logs, timeout and subreaper cleanup. It verifies the original complete Git inventory plus the exact eight new/changed target pins, refuses extra source files, and executes only the twelve exact new names. Original 30 definitions are unchanged and are not rerun in this gate.

Use the existing preparer/probe in a NEW workspace and NEW output directory. Apply INTEGRATION_AFTER_UNIT_STAGE.diff there, retain the original SOURCE_AUTHORITY.json (blob 2bbccead4aa47364a12c4af84de2324ef645802f, 8747 bytes, SHA256 74efebc463e27dd4e93cf01d5b295a84478235b511d2024371f2281cd7ac183d), then invoke the new runner with the newly created stage receipt, its exact SHA, the qualified existing toolchain probe and a create-only output path. Never modify or reuse the successful original30 workspace/target. The existing Cargo dependency cache can be read; this package adds no dependency or installation.

Compilation or test failure must retain its real stdout/stderr/result and prevent a qualification claim. The new handler registration is source only until an independently reviewed build/deployment is performed; no default production activation is included.

## Routing correction in source revision 2

The final source also adds wsp_staged_model to the existing RUNTIME_TOOL_NAMES list. Both call_tool and list_tools therefore use the existing runtime-enabled visibility rule; the plain filesystem-only configuration does not expose this Runtime-only tool. This is a one-line registration correction, not a new scientific candidate, resource limit, test case or production deployment. Revision 1 remains immutable and is superseded before the new test gate executes.
