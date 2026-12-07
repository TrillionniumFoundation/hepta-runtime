# Compiler gate follow-up: SHA-256 hexadecimal output

The first actual all-target Rust check found a compile error in the producer-provenance patch. This follow-up corrects that error without changing the owner protocol, the injected Python templates, native completion semantics, runtime policy, dependency manifest, or lock file.

## Actual failures retained

At base commit bdb63cf137ec2a9548e014b0ad5f7a840f9bb750, the matching installed Linux worker passed source-identity verification, local qualification guard regressions and cargo fmt. The unchanged command `cargo check --locked --all-targets --all-features` then exited101 after255.9239s. The two production calls attempted LowerHex formatting on sha2 0.11's digest array; that array does not implement LowerHex. Lifecycle:compiler_gate_failed_e0277.json; complete original logs and scripts:compiler_gate_failed_e0277.tar.gz.

The first provisional correction used hex::encode. It also failed compilation (E0433): hex was present only transitively in Cargo.lock and was not a direct crate dependency. No dependency was added, no lock file changed, and that failed provisional correction was not committed. Its full source/results/lifecycle are retained in compiler_gate_failed_e0433.json.

## Minimal correction

Four output expressions now iterate the32 digest bytes, format each byte with `{byte:02x}`, and collect a String. This is the existing standard-library idiom used elsewhere in this repository and always retains leading zeros and lowercase64-character encoding.

- src/mcp/runtime/jobs.rs: start_template_sha256 and the actual launch-time source rehash.
- src/mcp/runtime/jobs_prelaunch_fence_tests.rs: the pinned legacy-source check and exact injected-template identity check.

No other Rust file changed in this correction. All embedded Python constants are unchanged. The locked Cargo.toml/Cargo.lock remain unchanged. The producer capability check still binds the complete injected START code; legacy unqualified jobs still cannot receive a prelaunch cancellation certificate.

Exact corrected blobs:
- jobs.rs b07d109c8bd6bdd0f8c092de6e752038cd3266bf; SHA256cb457c016201aa456b9bee872804c81abfc86a849d9e0763eabe9497eb4dfc90.
- tests7d8122f6faaa3e093e094dbc7c15d8f35b493796; SHA256c9528a8d87d6c4bd3a25ffa1d52cba18e60402f2aa005b7c5495d59856874867.

## Actual corrected-source check

Existing worker: Ubuntu24.04.5, Rust/cargo1.95.0, rustfmt1.9.0, clippy0.1.95, nextest0.9.137. Cargo network access was disabled. No package/toolchain installation or service/authentication change occurred.

The corrected two-file working tree passed cargo fmt and the unchanged `cargo check --locked --all-targets --all-features` in128.5177s. Runtime job1a24ee80942-e37d-167d3 ended with authoritative exit0, complete durable logs and nonce-bound terminal receipt. compiler_gate_corrected_source.json records the exact corrected blobs and full source/check/result/terminal evidence.

This is an all-target compile check, including compilation of test targets; it is not execution of the Rust unit/integration suite. Remaining feature-mode checks, Clippy, nextest, reference/script gates and release builds still require actual execution. The earlier GitHub run47745066402 for bdb63cf was queued, not passed. The unchanged workflow is dispatched separately for this new commit, and its outcome is not inferred from local checks.

Independent source review by the neuron_audit agent has now passed for this four-expression correction. The reviewer reproduced each complete corrected source file exactly from the original blob using only the two stated transformations per file. This also establishes that the seven embedded Python constants are byte-identical. The review confirmed ordered32-byte output, two zero-padded lowercase digits per byte, and64characters total, with no dependency or API change. This is an independent source-semantic review; the reviewer did not independently rerun Cargo. The actual compiler receipt above is separately attributable to the runtime worker.

No deployed runtime, SSH configuration, authentication policy, original unknown-job record or model candidate was modified by this correction.
