# Precise remaining production integration work

Audited against runtime #179 at `16dbc208a21e4aca99dd576fb731a877598219dd`
and the newer #183 fixed AVText integration at
`c1ae4b51f70224a1c75e5c01449d627b959c1dfa`. The shared-cosine numerical kernel and
owned local research transaction are in #189. The source adapter in this package
is callable in process and executes no model. Neither package is currently a
production MCP operation.

| Boundary | Existing code to extend/reuse | Work that remains |
| --- | --- | --- |
| Closed request schema and dispatch | `src/mcp/rea_model_session_weight.rs`: `SessionWeightRequest`, `run`; `src/mcp/server.rs`: `rea_model_session_weight` | Add a distinct, versioned fixed shared-head variant with strict fields and explicit research-only semantics. Existing F32, SmallHCSN, late-quote, and AVText variants remain intact. |
| Server-owned authority | `rea_model_session_avtext_derived.rs`: `admit`, `Authority::revalidate`; `rea_model_session.rs` and `rea_model_session_index.rs` | Bind the exact retained source, original shared tensor orientation, authenticated owner and current policy. Recheck at publication and dispatch. A local CLI path or caller-supplied digest is not this authority. |
| Dataset/selection capsule admission | Existing retained REA/evidence stores and confined file readers | Resolve source features, text and selection through owned immutable artifact identities. The 733,008-byte research bundle exceeds the existing 1 MiB request cap when hex-encoded; do not increase that cap or accept arbitrary filesystem paths to transport it. The current native adapter verifies its fixed sources, but does not authenticate selection semantics or fresh data. |
| Fixed 24,576-word artifact | `weight_artifact_cohort.rs`; pattern in `weight_artifact_avtext_derived_{model,store}.rs` | Implement a separate compact manifest and exact fixed-matrix authority in the existing artifact owner. The generic `MAX_EDITS = 1024` and generic `SessionAuthority::authorize_guard` must stay unchanged. A raw local F32 file is not a full retained runtime checkpoint. Preserve non-head bytes and model-format semantics. |
| Owner task, quota and response cancellation | `runtime::effect_owner_fence`, `weight_artifact_cohort.rs`, `weight_artifact_avtext_derived_execution.rs` | Hold the original admitted permit through candidate publication and compensation. Use the shared capacity and quota, retain original response cutoff, and ensure caller cancellation cannot abandon restoration. The standalone `flock` journal is not wired to these owners. |
| Native phase budget and recovery | `weight_artifact_avtext_derived_journal.rs`, `weight_artifact_smallhcsn_clock.rs`, existing inverse owner | Persist graph/input/selection/parent/candidate/source/executable identities with nonrefundable phase claims and same-boot original deadlines. Reuse the qualified no-source inverse semantics while preserving the owner's canonical artifacts, seals and current-policy recovery rules. |
| Complete target computation | Qualified shared-cosine kernel; fixed AVText text and AV kernels where applicable | The present head uses original cached features and FP64 quotient arithmetic. Complete encoder, normalization/clamping boundary, FP32/HIP arithmetic, state/reset, and all consumers of the shared projection need separate parity and end-to-end task qualification. |
| Method/compiler route | Shared-cosine gradient/JVP/VJP/GGN exist in #189 | Native LDA, secant or Fisher trust-region proposal generation, direction selection and solver certification are not implemented by these packages. The study's Python proposals cannot be described as a native agent planner. |
| Actual task value and adoption | Existing conditional finite NDU planner; research gate in #189 | Fresh future-episode measurement, session-level repeated-testing control, correct financial utility/units, and a calibrated transition/value law remain necessary. Historical CREMA classification gates do not establish HeptaTrader NDU utility, learned continuation Q, or a global optimal policy. Promotion stays false. |
| Protocol delivery and executable qualification | `rea_model_session_weight_tests.rs`, `server_tests.rs`, external HTTP tests, root CI | Add strict wire/schema tests, exact real-source fixtures, cancellation and actual crash/inverse cases for the new route; pass both feature configurations and shipped-binary qualification. Local package tests do not satisfy the full-runtime gate. |

Adding a path dependency to root `Cargo.toml` also needs an identity compatibility
assessment: that manifest is embedded in persistent weight-guard request identity.
Do not make original recoveries depend on a newly compiled candidate or silently
reuse an old implementation commitment. Existing HIA migration and other closed
profiles are independent work and must not be overwritten.

The remote connection failure blocks observations of the running host and new
binary dispatch there. It does **not** explain the still-unimplemented schema,
authority, artifact-owner, method, full-function, or statistical-adoption items
above. They can be designed and implemented offline before device qualification.

The original checkpoint format is a PyTorch ZIP archive. A full-model publisher
must use a validated archive writer that preserves the storage/index/CRC contract,
or an explicitly qualified canonical safetensors export with tensor provenance.
The adapter deliberately emits a fixed research bundle; renaming raw F32 words
as a checkpoint would not implement that missing artifact boundary.

## Repository instructions

The exact base `AGENTS.md`, `.agents/architecture.md`, and
`.agents/tool-authoring.md` were read. They require pinned Rust, hard-tab format,
separate test modules, copyright headers, and the full root release gates for
runtime changes. They contain no rule limiting a runtime PR to 800 changed lines.
The new research Rust modules individually remain below 800 lines. Only isolated
package qualification is claimed here; the monorepo release gates remain open.
