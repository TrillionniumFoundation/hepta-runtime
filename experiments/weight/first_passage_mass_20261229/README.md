# HIA and Rust first-exit probability partition qualification

This component checks the Runtime's new `first_passage_mass` constraint against
an actual HIA machine-code implementation. Its semantics are documented in
[First-exit mass constraints](../../../docs/weight-runtime/FIRST_PASSAGE_MASS.md).
The three-event representation already exists in Hepta Neuron; this work closes
the missing constraint in the Runtime's guarded weight-edit interface.

## Run

```sh
python3 -B qualify.py \
  --hepta /absolute/Hepta \
  --rustc /absolute/rust-1.95.0/bin/rustc \
  --output /absolute/new-qualification
```

`--hepta` selects an explicit compiler source tree. The driver verifies the HIA
Core, invokes direct x86-64 machine-code generation and links its emitted object
with GNU `ld`. It generates no C or Rust implementation of the HIA kernel. Rust
is used only to compile the actual Runtime helper as a comparison and execute
its sibling unit tests. The build is not claimed to be a self-hosted compiler run.

For a second Linux x86-64 host, transfer `native_bundle.json` and
`first_passage.so` unchanged and use:

```sh
python3 -B qualify.py \
  --native-bundle /absolute/retained-bundle \
  --rustc /absolute/rust-1.95.0/bin/rustc \
  --output /absolute/new-host-qualification
```

The retained bundle binds the actual HIA source and artifact bytes. The report
contains their full hashes, the actual Rust version, source and driver hashes,
the complete deterministic case-stream hash, status counts and unit-test output.
These local identity checks are not publisher authentication or a proof that
an independently supplied bundle has trustworthy build provenance.

The driver makes 60,250 comparisons: 20,250 fixed-domain combinations, 30,000
tests around residual boundaries and 10,000 random full-width bit patterns.
The observed counts were 20,832 passing partitions, 25,200 mass/probability
violations and 14,218 invalid tolerances. HIA, Rust and reference statuses agreed
on every case. The five actual Rust helper tests passed on ROG with
`rustc 1.95.0 (59807616e 2026-04-14)`.

The tested HIA artifact was 22,288 bytes, with SHA-256
`8a6f315075b784e787f3ca29a474bcf9e1078b50668ef3c55f116082470c24c9`.
The case-stream SHA-256 was
`75e14afdc3de6f911a9ef2bce5efa84a8fbb177aafcdf7512c1035606f9eda56`.
An artifact built with a different compiler may have another identity and must
be executed again; an earlier report is not copied as its qualification.

## Runtime integration tests

The Runtime tests add a valid coordinated edit, an edit that reduces MSE but
duplicates surviving mass and therefore must restore the original bytes,
invalid and aliased column mappings, invalid tolerances, and a JSON round trip.
Run them with the existing guard and journal regression tests under both feature
configurations:

```sh
cargo +1.95.0 nextest run --locked --lib --all-features \
  --test-threads 1 --retries 0 --no-fail-fast \
  -E 'test(weight_guard) | test(weight_first_passage)'
cargo +1.95.0 nextest run --locked --lib --no-default-features \
  --test-threads 1 --retries 0 --no-fail-fast \
  -E 'test(weight_guard) | test(weight_first_passage)'
```

The component's report deliberately records `complete_runtime_gate_passed=false`;
those regression results must be retained separately. Neither test family runs
the Pocket4 trading model or demonstrates higher investment returns. No model
is adopted and no training process or active service is changed by this package.

### Integration validation still required

The retained [integration observation](qualification/runtime_integration.json)
does **not** report passing integration tests. The first isolated build omitted
two existing `include_*` inputs from its sparse checkout and failed before tests.
Both inputs were then recovered verbatim from the fixed base commit and recorded
by Git blob and SHA-256. After installing the specified nextest 0.9.137, the
second build hit its 4 GiB job memory cap while compiling the all-feature test
binary. The original systemd journal reports a kernel OOM kill; no cancellation
request file was present. The supervisor's terminal status was cancelled/-15,
not a test result. The second feature configuration had not been attempted.

Use the existing `.github/workflows/ci.yml` on a `codex/**` work branch before
integration. Its source job checks the exact pushed commit, uses Rust 1.95.0 and
nextest 0.9.137, serializes build jobs, and runs the complete all-target suite in
both feature configurations. Those runs include the guard, journal and new
first-passage tests. `workflow_dispatch` takes no custom inputs; select the
explicit branch or commit ref. The workflow has `contents: read` permissions
and does not persist checkout credentials. Publishing a work branch or reading
the workflow does not establish a passing CI run.
