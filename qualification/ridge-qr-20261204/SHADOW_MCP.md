# Complete Linux runtime through real MCP

The full runtime containing the QR repair built successfully and passed a
bounded synthetic integration through its actual stdio MCP interface. This
closes the uncertainty that a focused math harness might hide missing tool
registration, serialization errors, or a broken plan-to-artifact-to-guard path.

## Source and executable binding

| Item | Observed value |
| --- | --- |
| Production source commit | `f8fef63c51564386f16c7b07d9b0eda1829a8b04` |
| Source manifest | `shadow-source-manifest.json`, 546 files |
| Source manifest SHA256 | `2dab977b62c09585b3a906effc3da853109f72889e0c1ea17f81df2a548b19bf` |
| Source bundle SHA256 | `24d7d56f6c8ad05d7a26ec91b3439c914f51ae4b9f33b048bdb5928a0acbd4e1` |
| Rust | `1.95.0` |
| Build | `cargo +1.95.0 build --locked --all-features --bin hepta-runtime` |
| Full service binary SHA256 | `a734f9a81bb2a3a3639f4a18b559c5231e0680423bd91dc06f72863abe8eaca8` |
| Binary size | `56,824,176` bytes |
| Build result | Exit 0, `316.8518102169037` observed wall seconds |
| Integration result | 22 passed checks, 23 requests, two owned stdio sessions |
| Transcript SHA256 | `a5853109aac8dc2da1f4e70a5ac247dece692b2262bdc80db84601f328e26550` |
| Verification script SHA256 | `d59a87a02afe1fe74ce3b7a896d5a1a5a9383917de3a0cf8e2119dd617b448cc` |

The build used the complete production source and full service lock, without
changing dependencies or substituting a test entry point. `CARGO_BUILD_JOBS=2`,
`CARGO_PROFILE_DEV_DEBUG=0`, `CARGO_INCREMENTAL=0`, and an isolated target
directory bounded build resources. It is a debug build; the measured build
time is not a throughput benchmark or release-build qualification.

The durable build job was `1a23fbf6df1-e37d-81bb`; integration job
`1a23fc68e5f-e37d-8249` exited 0. Both service stderr files are empty. The source
manifest and result files are retained byte-for-byte; their hashes can be
independently checked. The transcript retains every call and response, with
the large tools/list response represented by names, pagination state and its
response digest.

## Isolation

The script verifies the selected binary hash, creates a new private output
directory, and refuses to reuse an existing one. The generated policy has one
disabled host because runtime configuration requires a host entry. That host's
execution, PTY, write, network, and detached-fallback permissions are false.
The only controller workspace root is the script's own synthetic fixture
directory. There are no weight worker profiles, no authentication tokens and
no listening ports.

Only the script's owned stdio children are started and stopped. The existing
MCP service, policy, model checkpoints and live model pointers are unchanged.
The candidate artifacts produced by these operations are inference-only
immutable copies. Acceptance is a supplied-fixture result, not authorization
to activate a production checkpoint.

## Executed checks

The server returned `rmcp 3.9.0`, negotiated MCP `2025-11-25`, and advertised
113 tools under this restricted policy. All eight newer native operations
were successfully called:

| Operation | Verified behavior |
| --- | --- |
| `weight_linear_ridge_plan` | A lost-penalty case reaches the augmented QR path and returns exact represented F32 edits `[1,1]`. |
| `weight_guarded_linear_patch` | SHA-pinned source and exact F32 edits flow into native forward evaluation; strict MSE gain accepts an isolated candidate. Harmful, zero-gain and preservation-violating edits reject and restore the original bytes. |
| `weight_cohort_patch` | Two tensor edits publish one inference-only cohort; the joint exact-F32 L2 budget is enforced before publication. |
| `weight_cohort_restore` | The entire cohort is restored byte-for-byte. |
| `weight_bellman_plan` | A synthetic finite DAG returns independently specified values `[2,4,3,3.75]` and actions `[0,5,1,3]`. |
| `weight_semantic_replay` | The native core computes hidden features and its analytic teacher from a hash-bound synthetic checkpoint/public instance. |
| `weight_semantic_certificate` | The semantic-to-exact-arithmetic join produces the expected infeasibility witness on that synthetic instance. |
| `weight_continuation_certificate` | A separate direct exact-checker call agrees with the joined certificate. |

The script also calls `weight_linear_forward` and `weight_artifact_restore`.
The accepted candidate predicts `[1,1,2]` for the fixed inputs. A norm radius
of `1.4` rejects the `[1,1]` change before publication because its norm is
`sqrt(2)`. A wrong source hash also refuses before publication. Lower MSE
cannot override an explicit preservation constraint. The original source
file remains byte-identical throughout.

After a normal EOF shutdown, a second newly initialized stdio process uses the
same isolated policy/state. Repeating identical accepted and rejected guard
requests recovers the same durable identities and verified restoration. This
is an actual process restart, not a repeated function call within one process.

## Reproduction

Use a fresh checkout containing the recorded production source. Build with the
repository lock and Rust version, then hash the resulting binary and pass that
observed digest. A different reproducible build may have a different binary
hash because of build paths or environment; record it rather than substituting
the original receipt.

```bash
cargo +1.95.0 build --locked --all-features --bin hepta-runtime
sha256sum target/debug/hepta-runtime
python3 qualification/ridge-qr-20261204/shadow_mcp.py \
  --binary target/debug/hepta-runtime \
  --expected-binary-sha256 THE_OBSERVED_BINARY_SHA256 \
  --source "$PWD" \
  --output /tmp/hepta-wsp-shadow-new-output
```

The output directory must not already exist. The script derives expected
semantic source hashes from `--source`; use the source that produced the
selected executable. A source mismatch is expected to refuse rather than
silently weakening the binding. No network or GPU is needed by the test.

## Scope that remains separate

This integration does not inject SIGKILL during an in-flight request. Its
`interrupted_inflight_request_tested` field is false. The repository has separate
guard-journal crash/recovery tests; their execution belongs to the full CI
result, not this shadow receipt. No claim of crash recovery is inferred from
the graceful restart alone.

The synthetic semantic witness is not proof that an actual HeptaTrader model
is unrepairable. The finite DAG result is an optimum for that specified DAG;
it is not a global NDU optimum for an end-to-end trading system. Task quality,
held-out generalization, monetary value and production deployment are not
measured here. The public Pen experiment in the parent README separately
measures numerical fidelity, without claiming a classification gain.

The current live Mac controller remains a separate deployment problem. The
[deployment audit](DEPLOYMENT_AUDIT.md) identifies the real tool and platform
gaps; these cannot be fixed by refreshing a connector's cached tool list.
