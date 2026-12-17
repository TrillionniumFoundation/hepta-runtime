# Prior P1 bridge: actual module integration and remaining release boundary

Read-only audit of Runtime research commit
[`c6e41dde28bf828823ee10dca7d09a13af836209`](https://github.com/TrillionniumFoundation/hepta-runtime/tree/c6e41dde28bf828823ee10dca7d09a13af836209),
tree `b2f74989afa59b530c616415ab2c0ccdb759f019`.
No code in that branch was changed or executed by this audit.

**The branch has already connected its native research transaction owners to
the real Runtime module graph and authenticated MCP router.** The older example
README saying that it is unbuilt is not an accurate description of this commit.

The actual [`src/mcp/mod.rs`](https://github.com/TrillionniumFoundation/hepta-runtime/blob/c6e41dde28bf828823ee10dca7d09a13af836209/src/mcp/mod.rs)
declares `wsp_domain_owner` and `wsp_model`.
The actual [`server.rs`](https://github.com/TrillionniumFoundation/hepta-runtime/blob/c6e41dde28bf828823ee10dca7d09a13af836209/src/mcp/server.rs)
(Git blob `822c469de5b066c86387fbc2d6c595238ec262b5`) imports and registers
`wsp_staged_model` and `wsp_model`, resolves authenticated owner scope, and
applies the F64 Linux visibility restriction. This is not just an unapplied
patch or dead example directory.

The [`wsp_model` request type](https://github.com/TrillionniumFoundation/hepta-runtime/blob/c6e41dde28bf828823ee10dca7d09a13af836209/src/mcp/wsp_model.rs)
admits inspect/apply/reconcile/rollback with an installed profile and exact
versioned handle. It rejects unauthenticated scope. It does not accept an
arbitrary executable, unversioned weights or a caller's alleged native result.
The inspected [`product owner`](https://github.com/TrillionniumFoundation/hepta-runtime/blob/c6e41dde28bf828823ee10dca7d09a13af836209/src/mcp/wsp_domain_owner/f64_native_chain/product/mod.rs)
binds the original process requests, retains a writer lease and the shared
effect-owner permit through native process custody, observes opaque original
jobs, and automatically follows its frozen inverse/rollback sequence after a
verified negative gate. Reconcile never launches an unsubmitted stage; only an
explicit continuation of the original apply/rollback can do that.

The inspected [`ModelStore`](https://github.com/TrillionniumFoundation/hepta-runtime/blob/c6e41dde28bf828823ee10dca7d09a13af836209/src/mcp/wsp_domain_owner/f64_native_chain/product/store.rs)
uses full record/authority/profile/pipeline commitments, monotonic generation
and revocation, exact predecessor/after checks, retained whole-artifact snapshots
and recoverable commit publication. Its unknown state is not silently treated as
an accepted new version. A committed response still explicitly reports
`fresh_model_quality_proved=false` and `production_adoption=false`.

## What is and is not closed

The branch's [current product qualification record](https://github.com/TrillionniumFoundation/hepta-runtime/blob/c6e41dde28bf828823ee10dca7d09a13af836209/docs/qualification/wsp_native_product_v3_5177/README.md)
reports the actual V3 component run: exit 0, formatting, strict Clippy in both
feature configurations, eleven product/router boundary tests and a fresh MCP
binary. The recorded binary SHA is
`784ac3dfd25db9c1802d73685411062e15bd0ec861c49f2ac5a8320a57ed0c88`.
The manifest explicitly says that these checks executed no model forward,
scientific DP or HIA call; authenticated service/native-job evidence is a
separate obligation. This audit inspected the retained source and records; it
did not independently rerun their qualification.

The [dependency correction](https://github.com/TrillionniumFoundation/hepta-runtime/blob/c6e41dde28bf828823ee10dca7d09a13af836209/docs/qualification/wsp_native_product_v3_5177/INTEGRATION_DEPENDENCY_CORRECTION.md)
also retains a real public-source failure. The first full-CI attempt passed gates
1–2 and failed gate 3 because `weight_artifact::preview_with_roots` was omitted
from the initial integration. The corrected commit restores the exact compiled
helper. A comparison of all 532 source/Cargo/build paths found that helper to be
the sole discrepancy. The corrected commit still has
`whole_corrected_commit_full_CI_passed=false` in its source manifest; a complete
rerun of the nineteen workflow gates remains required. Component tests and an
authenticated canary must not be used to erase that distinction.

Its installed F64 profile is a closed, one-cycle AXIS1 pair with changed support
`[97]`. It does not expose a general planner or arbitrary circuits, update a
default live trainer/serving pointer, or establish fresh independent model
quality. Those are scope limitations, not evidence that the bridge is absent.

R22's separate `agent_transaction` increment concerns the old 2,379-F32 Preview,
an approved Python domain callback, actual-parent budget-before-quality ordering
and one-use quality evidence. It is not the first native WSP transaction owner
and should be integrated with, rather than described as replacing, this prior
Rust/HIA owner work.
