# Current HIA authority versus the unchanged Rust reference

`qualify_reference.py` is an independent qualification author, not a public
runtime implementation. It takes the complete real current native, legacy, and
kernel captures. It rebuilds the original Rust target at `d3d75c30719db966b004756f610007a7c723729e`
and compares every output byte with the observations from those captures.

The original `execution.py` process implementation, 300-second Cargo build,
60-second replay limits, Rust 1.95.0, 133-package lock, build script, access-only
shims, complete generated functions, and full crate/source verifier execute
unchanged. A private Cargo target starts empty. An optional read-only Cargo
registry source supplies only checksum-checked locked archives and sparse-index
records; no previous executable, target, generated source, or fixed result is
reused. All 105 native, 122 legacy, and 16 kernel original rows must match as
complete byte streams, including actual observed stdio owner inputs.

`INPUTS.json` binds every qualification input and all six current Rust comparison
files by Git object, byte length, and SHA256. The Runtime's complete native source
binding and clean Git tuple are checked before and after. Both upstream receipts
are supplied by exact digest, their nine physical current images must agree, and
their recorded process identities, original deadlines, and complete input streams
are checked. The author has its own clean immutable Git identity. Its evidence
does not substitute for the upstream native buffer or packer qualification.

## Current middleware remains a separate obligation

At the admitted Runtime source used for this author, the original crypto module
and owner generator are unchanged. Current `caller_scope.rs` additionally owns
`verify_selected_hia_http_token` and `resolve_hia`. The current HTTP middleware
selects the HIA token verifier and captures the HTTP resource request. The current
Cargo manifest/lock also adds the Linux `http-body` direct dependency.

The author emits full source differences in `SOURCE_COMPARISON.json`. Successful
replay is explicitly `historical_rust_reference_only=true` and
`current_rust_replay_qualified=false`. It does not qualify current HTTP routing,
concurrent session binding, production activation, or removal of the old stack.
Those gates must execute against their actual current owners separately.

## Invocation

Run the author with `python -I -B`, a separate output directory, its exact
`--producer-commit`, the Runtime `--expected-runtime-commit` and
`--expected-runtime-tree`, `--serial-capture` and `--kernel-capture`, and each
capture's exact `--serial-receipt-sha256` and `--kernel-receipt-sha256`.
`--registry-cache` may point to a read-only existing Cargo `registry` directory.
The final `QUALIFICATION.json` records the distinct upstream native invocations,
fresh Rust process receipts, complete capture seal, source comparison, and scope.
