# Explicit owned-byte HIA weight profile

The `weight-owned-v1` build contract adds `hia_slot_acquire`,
`hia_slot_invoke`, and `hia_slot_release` to the current twelve-tool HIA
catalogue. Select it explicitly with
`HEPTA_HIA_BUILD_CONTRACT_PROFILE=weight-owned-v1` when building. The default
catalogue and the eleven-tool `c703-native-v1` catalogue retain their exact
bytes. These build profiles are mutually exclusive. A default build exposes
twelve HIA tools; it cannot admit an owned-slot request.

The extension preserves every current tool schema, including the current
scalar-call equivalence proof and retained-profile rules. It adds no caller
choice of worker executable, native address, arbitrary path, proof override,
or result width. Core call results remain one checked `u32`. HCSN F64 bytes
use the separate `hepta.weight.hia-window-transform.v2` request/receipt; the
original v1 frame still accepts only two- and four-byte elements.

The existing artifact cohort owns the complete checkpoint comparison, exact
global and member budgets, store lock, durable intent, staging, atomic
publication, and inverse restore. An owned provider can run only after that
intent has been retained. Its acquisition, invocation, and release records
bind the same selected release, complete original job, captured authority,
request body, and key. An unknown or interrupted call keeps its original
owner. It does not grant a replacement call or a new lease. A native refusal
does not fall back to a Rust transform.

The F64 library entry is an explicit HCSN-format path. It does not reinterpret
a safetensors request, change an active model pointer, migrate optimizer
state, or declare a trading/model quality improvement. The existing 2 GiB
model, 8 GiB store, 512 KiB manifest, 128 artifact/journal, 32-member, and
1024-element bounds remain. Owned invocation inputs have an additional
128 KiB aggregate bound, and one edited window is at most 64 KiB.

Use `deploy/hia_mcp_catalog.py --build-contract-profile weight-owned-v1`
only for the selected fifteen-tool family. Its optional `--native-tools`
input must be the complete observation from the exact built binary.
Freezing the schema alone does not observe a service, load a native image,
prove a call, or authorize activation. The separate public gateway and
whole-operator facade retain their existing contracts.

A new binary needs the original isolated Rust checks in both feature modes,
the explicit profile's owned-slot and retained-owner tests, and separately
pinned actual v1/v2 native helper qualifications. The five v1 and three v2
native Rust tests are ignored by the ordinary suite and must be selected
explicitly with their exact image manifests and hashes. Their results belong
to that source, binary, compiler, image, and host combination. Neither a
schema comparison nor an older VM/native pass qualifies a rebuilt owner.

## Upstream codec and fixture provenance

The following inputs retain the complete bytes already referenced by the public
[hepta-private-ci commit `45f4d808197b04a6a68ba4b2ac3d6f0c80944573`](https://github.com/TrillionniumFoundation/hepta-private-ci/tree/45f4d808197b04a6a68ba4b2ac3d6f0c80944573/codex-rs/hepta-neuron):

| Local file | Upstream path below `codex-rs/hepta-neuron/` | SHA-256 |
| --- | --- | --- |
| `src/mcp/weight_hcsn_qvi_codec.rs` | `src/hcsn_qvi.rs` | `dd67a32894130ac8ea3eac4e6252ba662015fcd0bce209b972b763ed056fed28` |
| `tests/fixtures/hcsn_qvi/trained_raw.hcsnq` | `fixtures/hcsn_qvi/trained_raw.hcsnq` | `143327a76405958b17ccf3ea6f7c3db50b5f4f9efca4c7f339104562a7b39299` |
| `tests/fixtures/hcsn_qvi/trained_anchored_folded.hcsnq` | `fixtures/hcsn_qvi/trained_anchored_folded.hcsnq` | `0ceae27ca0dab28d059612fc88d395475e543f349c71c4122eafb3f1204e3f26` |

The codec is 18,313 bytes and each fixture is 1,526 bytes. These are the
upstream finite QVI fixtures, not Pocket4's active base model or adapter.
Their public origin does not publish or qualify any private research result.
The codec's local formatting exclusion preserves its exact upstream identity;
its source is not reformatted or assigned an invented copyright notice.
The upstream repository provides the Apache-2.0 license in `LICENSE` and this
`NOTICE`, retained here for attribution:

> OpenAI Codex
> Copyright 2025 OpenAI
> 
> This project includes code derived from [Ratatui](https://github.com/ratatui/ratatui), licensed under the MIT license.
> Copyright (c) 2016-2022 Florian Dehau
> Copyright (c) 2023-2025 The Ratatui Developers
> 
