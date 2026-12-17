# Cohort / paired-episode HIA handoff

This opt-in research integration connects the existing native Rust cohort owner,
the original Campaign alpha ledger, a fixed complete-episode provider and the
previously qualified HIA arithmetic image. It does not register or activate a new
production MCP tool. The available provider is a synthetic two-step F32 task;
there is no Hepta Neuron or market-quality claim.

## Actual route

The research example `weight_cohort_research_owner` calls the original
`cohort::patch` and `cohort::restore` functions, including the existing effect
fence, retained owner transaction, exact joint norm budget, artifact store,
intent/outcome journal and complete readback. Its `subject` operation calls the
new read-only `cohort::evaluation_subject` accessor. That accessor authenticates
the original cohort manifest and model and imposes the reference harness's
64 MiB snapshot limit. The existing store's 2 GiB publication cap is unchanged.

The cohort implementation launches its parser through
`current_exe rea-model-worker --request ...`, with the already admitted model
descriptor on stdin. The example delegates this private subcommand to the
original `rea_model::serve_once`. It preserves the original parser limits,
seccomp and raw response framing. A preliminary example without that delegation
correctly failed at model parsing before any episode seed was consumed; the
failure is retained in the evidence.

The Python adapter is `workers/weight/weight_runtime/cohort_campaign.py`.
It verifies the operator-selected profile, owner executable, runtime
configuration, native gate, qualification, full baseline and full cohort model.
The provider and tensor-map/objective/data/dependency commitments must match the
cohort Identity. The candidate's complete bytes and the original baseline reach
the existing `Campaign.run`, which reserves its own slot before drawing seeds.

The new handoff intent and completion records live inside the existing Campaign
directory. They bind the exact native subject, profile and request; they do not
allocate a second alpha ledger. A changed cohort under the same request is
rejected. Retries authenticate the existing Campaign record and never rerun its
episodes. A rejected or unknown candidate uses a stable derived restore request
against the original cohort owner. The restored artifact is opened through the
native subject accessor and must have the full original SHA. A lost restore
response is reconciled with the same restore identity. `OwnerOutcomeUnknown`
retains the canonical request, its SHA and the reason. Empty, truncated, invalid
UTF-8 and malformed responses, unexpected process exits, and generic bridge
errors all require reconciliation. An error response alone cannot prove that
the original owner did not commit before an I/O failure.

No candidate overwrites a live incumbent. Restoration publishes another
immutable artifact. A timeout or missing owner receipt remains unknown rather
than being reported as successful rollback.

## Installation and trust boundary

The profile is an **operator-trusted installation**, not an untrusted MCP tool
argument. It selects exact local paths and SHA-256 values for the Rust binary,
runtime configuration, the original `paired_ndu.py`, native image and its
qualification. As with existing configured executables, a profile must be
admitted by its owner before a future public tool can use it. This patch does not
supply that production authorization or modify the current HIA route registry.

The adapter imports only the registered synthetic episode provider. It accepts
no caller Python callback. Loading the original gate module from the operator
installation preserves the exact already-qualified source rather than creating
a second implementation of its alpha accounting. Source/code pins detect drift;
they do not authenticate outcomes or protect against a same-privilege adversary.

Install a normal, singly linked copy of the compiled example. Cargo may create a
hard link in its target directory; the adapter intentionally rejects such an
installation. The test records the copy's SHA, original and installed link counts
instead of weakening the guard.

The native subject and Campaign transport impose a 64 MiB complete-snapshot
limit and reject larger files before evaluation. The one registered synthetic
provider is narrower: it accepts only its specified six-parameter F32 tensor map
and a serialized file no larger than 8,192 bytes. This is not support for arbitrary
models below 64 MiB. A streaming model interface and an authenticated real Hepta
Neuron complete-episode provider remain separate work.

## Reproduce the scoped qualification

Build using the repository's Rust 1.95.0 toolchain and the unchanged lockfile:

```sh
cargo +1.95.0 build --locked --offline --no-default-features \
  --example weight_cohort_research_owner
```

Create an isolated mode-0700 installation/output parent and copy the built
executable to a new singly linked mode-0500 file. Use the unchanged original
`paired_ndu.py`, `ndu_gate.hepta`, `ndu_gate.so` and
`qualification.json` from the paired-NDU gate qualification; the source,
reference, native-image and qualification bindings are rechecked.

```sh
python3 experiments/weight/cohort_ndu_integration_20261217/qualify_cohort_campaign.py \
  --owner /absolute/private/weight_cohort_research_owner \
  --expected-owner-sha256 ACTUAL_COMPILED_SHA256 \
  --gate-install /absolute/private/original-gate-installation \
  --worker-package /absolute/checkout/workers/weight \
  --output /absolute/private/new-qualification-output
```

The driver freezes its case order, input fixture, full source identities and
deterministic 384-seed tape before the first native patch. The same six-parameter
two-tensor model is parsed from its entire serialized checkpoint for each policy
episode, with a full linear forward at every visited state; there is no reused
feature or logit cache. The native owner
applies actual exact F32 edits. The fixed two-step task returns complete utilities
in [-1,1].

This deterministic tape is for software qualification. The outer result always
sets `statistical_admission_passed=false` in every supported mode: this adapter
has no admission authority. `conditional_statistical_gate_passed` can be true
only for the separate optional `synthetic_fresh_simulator` profile. That profile
remains limited to the declared synthetic provider and the original Campaign's
trusted-simulator assumptions. Every outer result carries those assumptions,
the operator-trusted profile boundary, and the explicit lack of external outcome
authentication and same-UID information isolation. Neither fixtures nor hashes
turn these assumptions into verified independence.

The checks include a passing native path, negative-result restoration, exact
retry, same-ID content conflict, wrong objective identity, an interrupted seed
vector with a consumed unknown slot, five damaged responses after real native
restores, wrong native-image identity, and a mismatched campaign baseline.
The response faults are empty bytes, truncated JSON, invalid UTF-8, a JSON array
in place of an object, and a generic reported error. They all reuse the same
native restore request and artifact. Only the delivered subprocess response is
altered; each underlying native restore really completes. Interruption and
transport faults are explicit qualification inputs; evaluator and owner
numerical results are not mocked.

The final v4 run passed eight grouped checks, making 46 actual owner calls and
three HIA calls with results `[1,0,0]`. It retained four original Campaign slots,
including one unknown slot; emitted 384 fixed seeds in 385 draw attempts; and
completed 768 policy episodes (384 paired comparisons) with 1,024 F32 forwards.
Its 769 checkpoint parses include one initial baseline validation. After the
first lost-response attempt, the remaining faults and successful retry added
no seeds, episodes or HIA calls. The final run took 1.77 seconds including
subprocess overhead on the recorded isolated host. This is a software route
check, not a model-quality or speed comparison.

## Scope of the patch and records

The code adds a read-only native subject accessor, two sibling Rust tests, one
small original-owner CLI bridge, the Python handoff, and the fixed provider.
It does not replace the existing cohort request schema, change historical
artifact bytes, add an optimizer, alter alpha allocation, change the original
Hoeffding/HIA kernel, modify a frozen scientific experiment, or change
`production_activated` / HIA registration declarations.

The cohort implementation source fingerprint includes its own source bytes.
The new binary therefore has a new implementation identity. This patch is not a
migration authorization for old pending cohort intents. A future installation
must reconcile original jobs under their original owner before admitting a new
implementation/profile. Old artifact readback remains explicit and verified.

The complete source closure was pinned to runtime commit
`8d2cb6168d03ab03a3a0fc525342efef29c478e8`; the changed files and exact patch are
listed in `PATCH_MANIFEST.json`. All initially missed fixtures were recovered
from that same commit, and Cargo.lock remained unchanged. The evidence retains
the original missing-fixture compiler failure, the memory-limited lib-test
failure, the hard-link installation refusal and the missing-private-parser
entry failure, followed by the actual corrected runs.

The scoped new Rust tests were run with no default features, one CPU and one
test thread. A test-only opt-level 0 / 32-codegen-unit profile reduced LLVM
memory after a one-unit test compilation exceeded its 6 GiB address-space cap;
the successful example has its own recorded build profile and executable SHA.
This is not the repository's full all-features/nextest release qualification.

The three touched Rust files retain their Apache headers and module docs.
The first recorded `rustfmt --edition 2021` formatted all three; a second
successful invocation formatted the final parser-forwarding example. The two
cohort source digests remained unchanged between their successful formatting,
scoped tests and final example build. This is not a claim that repository-wide
`cargo fmt --all -- --check` was run.

## Required gates still pending

This source change is intended for a research branch and draft PR. The following
repository gates have **not** been run on the final proposed commit:

```sh
cargo +1.95.0 fmt --all -- --check
cargo +1.95.0 check --locked --all-targets --all-features
cargo +1.95.0 check --locked --all-targets --no-default-features
cargo +1.95.0 clippy --locked --all-targets --all-features -- -D warnings
cargo +1.95.0 clippy --locked --all-targets --no-default-features -- -D warnings
cargo +1.95.0 nextest run --locked --all-targets --all-features \
  --test-threads 1 --retries 0 --no-fail-fast
cargo +1.95.0 nextest run --locked --all-targets --no-default-features \
  --test-threads 1 --retries 0 --no-fail-fast
cargo +1.95.0 build --locked --all-features --release --bins --examples
```

The nextest version required by the pinned repository is 0.9.137. Its separate
processes are necessary for the full suite; the two scoped `cargo test` cases do
not substitute for it. The exact-head and prospective-merge CI lanes, descriptor
file-safety, frozen REA mapping/evidence, control-plane/Python regressions and
controlled shipped-binary/parser gates in `.github/workflows/ci.yml` also remain
pending. No release, deployed MCP, old-journal migration or installed-service
qualification follows from this patch.

See `FINAL_QUALIFICATION.json` and the retained per-stage/raw owner-call records
for the observed results. Public MCP deployment, a wholly HIA cohort owner, a
real task/provider support contract and market/model benefit are not asserted.
