# Native arithmetic qualification, 4 December 2026

The standalone checker was compiled with Rust 1.95.0 on the configured desktop
host in an isolated directory. It used two CPU quota units, nice 19, a 2 GiB
memory limit and a 600 second supervisor limit. It did not load a neural model,
allocate a GPU, change a checkpoint, or register an MCP tool.

## Recorded gates

The lock was first reduced from the retained full-runtime lock to the
standalone dependency graph. The first offline check stopped because the
desktop cache did not contain `anyhow 1.0.104`. A subsequent `cargo fetch
--locked` fetched the selected versions; no dependency version was changed to
make the build pass. All subsequent check, test, clippy and release commands
used both `--locked` and `--offline`.

The successful durable build job is `1a23ff54e61-e37d-858e` and its terminal
receipt reports exit 0 with complete durable output. Format, check, all seven
tests, clippy with `-D warnings`, and the release build passed. The independent
Python Fraction comparison of the two anonymous fixtures passed. The exact
results are retained in `build-result-v2.json`, `v2-3.stdout`, `v2-3.stderr`, and
`public-result.json`.

After adding the required module documentation to the test file, final job
`1a2400b41b8-e37d-865a` repeated the locked offline gates successfully in the
same isolated directory. `build-result-v3.json` and `v3-2.stdout`/`v3-2.stderr`
bind the final three Rust source files. The arithmetic source and release
binary hashes are unchanged. This final run also binds the updated exact-trace
evidence described below.

The release binary is 664,616 bytes with SHA256
`f14ee84ed158546bca3b69d9fc561a0744e2f57ae26535ddfafa52f18c743ee9`.
The checked arithmetic source SHA256 is
`ec6c1d8b1607729f9affbba99d77a49e51dfa3b528695ca8f0b5a402ece24ab0`.
The standalone lock SHA256 is
`acb7f62940da185a367a4d8868421d2405c43caa80ca2a80209b4942458bade4`.

An earlier pure-verification launch on ROG, `1a23fec8712-e37d-84f3`, returned
an unknown launch outcome. An identical request and idempotency key reconciled
to the same unknown record without relaunching it. It has not been described
as cancelled, stopped or succeeded. The desktop qualification is independently
bound to its own host, files, binary and terminal receipt.

## Actual-model scalar cross-check

The same release binary then evaluated 32 rational witnesses supplied by the
separately retained, private TRAIN32 exact-trace research report with SHA256
`cccf02f6dc76d66f9d923f87a6d33f307a0c2980070bc70814d20b3ea83c8217`.
Its exact output was read back by pinned file version and SHA256 and compared
locally against a fresh Python `fractions.Fraction` evaluation of every row.
All 32 rational upper bounds and signs matched exactly: 31 were strictly
negative and one was indeterminate. Private witnesses and native row results
are not included in this qualification directory.

The native result SHA256 is
`688bea9ce50faf3c743d4e44a7c3fb98a3be7145ba4ec097690220186e8bc38d`;
its certificate SHA256 is
`9886436099c9023f50c147f1ec66184b2be9e2398b5b0eb02cec07b4a0eb0e69`.
The durable evaluation job is `1a23ff7a47c-e37d-859d`.

The subsequent exact-trace v2 report, SHA256
`333658aaa7dfcc4196b56fa483e7896864f44a6c55eed737b916c95b6ae4790a`,
adds explicit execution-source, freeze/profile receipt and F32 trace-array
manifest bindings. Its complete outward-certificate and machine-envelope
objects are identical to v1. The final native run above evaluated a newly
bound v2 envelope, and a fresh local Fraction comparison again matched all
32 rows. That native result SHA256 is
`f4a864100d43c46c4a2c1b5506f038b9607b22a233c46a32e656435dc84dc91a`;
its certificate SHA256 is
`1b8e2daa2bd55190e03b43f3dc4337fca5985b1fa2f3c2628d4faf437c8c4cf7`.
The Rust core still does not independently authenticate or replay those
external bindings; the richer envelope does not enable admission authority.

This comparison qualifies exact arithmetic on the supplied scalars. It does
not independently replay the model, norm denominator, stable-factor domain,
GELU interval oracle, CPU floating-point trace or external evidence bindings.
The Rust response explicitly marks those checks as unverified. All outcomes,
including negative bounds, retain `planning_hard_reject=false`,
`effect_authority=false`, and `production_admission=false`.

No accuracy, NDU return, calibration, generalization or globally optimal edit
claim follows from these checks. A positive or zero upper bound also does not
establish that an admissible repair exists.
