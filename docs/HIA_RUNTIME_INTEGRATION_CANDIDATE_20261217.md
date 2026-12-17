# Runtime integration candidate: 17 December 2026

This record describes a source assembly prepared after the original validation
runs below. It does not relabel those runs as execution of the combined tree.
No installed service was changed while preparing this candidate.

## Fixed inputs

| Input | Commit | Tree | Contribution |
| --- | --- | --- | --- |
| Validated Runtime PR head | `e54bbd34e8f5dadc21ef8487146355a28fb0398a` | `de625870cdab8774eb5270ce3daf713e70fa1de8` | HIA contract, unknown-operation handling, Darwin mode promotion, descriptor budget and portable fixtures |
| Current main research source | `4c68a0c961904d57d6d3366e8f9126486b28594e` | `cbf4d0da660a60729b8e3dbd33f7c12397fb23eb` | Existing paired-NDU research and its original qualification records |
| Tested prospective merge | `8d385d4a0837c2d705bf370d1ea77302ef39062b` | `672d98e6dce928b5ed1d7c43443fb191b967b0da` | Exact parent tree for this assembly; ordered parents are main 4c68 and Runtime e54 |
| Corrected workflow source pins | `fe34bfd99aac15484affa6ae5dbfa17c6c0c874a` | `a4f08cfb7899fa4a89e7b55ea8c0d64db477c042` | Two existing workflow files, changing only the frozen Hepta commit |
| Immutable NDU loader follow-up | `ede603f12c002d823eaa871f0ea76c585e580ae2` | `153945979a8473d3f159e4e7b619b5257c655618` | Five existing follow-up blobs in the NDU qualification directory |

Both corrected workflows select Hepta
`21328c9acefd6edc105cf92106026b15758ca11c`, tree
`32c5ee9fa7350a25eefe3fee11320e2470714e17`. The installed-worker identities
remain those already recorded in [HIA_AGENT_NATIVE_MCP.md](HIA_AGENT_NATIVE_MCP.md):
worker `7020b8c443996355229ea1ff8401cce48a0042c4ed6f9ce53c7a28044f0cc1bf`,
backend `fa3a1064a78f0a3c292e42cee36453e6627366c23e39793dc3db17e9308334f9`,
and catalog `96718468897a64b9518bb886ce846f23319c9f446d4f87f97e67d57607abe771`.

## Source assembly and conflict checks

Complete recursive Git trees were compared with `truncated=false`.

The e54-to-prospective difference contains exactly 31 paths: the top-level README,
seven paired-NDU experiment files, eleven toolkit-reproduction files, and twelve
NDU e-process qualification files. There are thirty additions and one README
modification. The e54 tree contains 9,759 blobs; the prospective tree contains
9,789. Every other blob identity and file mode is unchanged, including all 650
Rust files and the existing `src/`, `vendor/`, Cargo manifest/lockfile, build
script, toolchain configuration, and embedded catalogs. The top-level README is
Cargo package metadata and is recorded as a changed file.

The two workflow changes from fe34 and the five NDU follow-up changes from ede603
are copied as exact Git blobs. Each affected path's preimage in the prospective
tree equals its preimage in the respective original parent. The two sets do not
overlap, and no conflict resolution changes either implementation. This document
is the only additional file in the assembly.

The NDU changes retain the existing mathematical proof, build receipts,
68,624-case arithmetic qualification, reference implementation, and historical
manifest unchanged. They add a separate loader follow-up and repair the
hash-to-loaded-object identity boundary. See
[LOADER_IDENTITY_FOLLOWUP.md](../qualification/ndu_paired_mean_eprocess_20261217_77ebb/LOADER_IDENTITY_FOLLOWUP.md).

No Runtime Rust source, compiler configuration, catalog, dependency, production
transport, or process-owner implementation is changed relative to the tested
prospective tree. Equal source inputs are evidence of a source-preserving
assembly; they are not a new complete test execution.

## Original validation and its source boundaries

| Original observation | Actual result | Attribution |
| --- | --- | --- |
| [Runtime exact-head job 154463979964](https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/50098638602/job/154463979964) | 2,877 all-feature tests passed with 46 original skips; 2,832 no-default tests passed with 34 original skips; zero retries. Formatting, both check/Clippy modes, extra regressions, release build and shipped-binary controls passed. | e54 only |
| [Runtime prospective job 154463979545](https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/50098638602/job/154463979545) | Same test counts and original skips, zero retries; all original stages passed. The log asserts the actual checkout and prints both merge and source-head identities. | 8d385 / tree 672d only |
| [Corrected Audited job 154503048597](https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/50109700345/job/154503048597) | 117 configured MCP checks passed, cold 11/11, language 1,330/1,330, and all Typed prerequisites passed; original 180-second cold and 3-second cleanup limits retained. | fe34 Runtime + 21328 Hepta |
| [Independent exact pair](https://github.com/TrillionniumFoundation/Hepta/actions/runs/50098320424) | 121 original lifecycle checks, 8 scalar-call checks, cold 11/11, and 1,330 language checks passed. | e54 Runtime + 21328 Hepta |
| NDU immutable-loader follow-up | 21/21 on Python 3.12.16 and 21/21 on Python 3.13.5, without skips or retries; Linux x86_64, glibc 2.41. | Exact ede603 loader/test blobs; see its separate original verification record |

The Audited command does not enable four optional native slot-status checks. Its
117-check result remains separate from the independent 121-check pair. The
corrected Common workflow has not yet had a separate standalone execution.

Both original Linux Rust jobs' shipped-binary reports identify the actual
`target/release/hepta-runtime` CLI as 25,935,352 bytes with SHA-256
`ac5249b94cbb49f6026564e9acbed4ae9f9b9cb0320ad9c71d3958f9d40c9faa`.
The cancellation fixture copied and executed that CLI as its MCP parent. These
retained report artifacts do not themselves contain the CLI binary, and this
observation does not constitute an installation receipt.

The earlier stale-Hepta workflow failures, Mac fixture failures and timeouts,
and pre-fix NDU path-replacement and plain-procfd-name counterexamples remain
historical observations. Nothing in this assembly rewrites them.

## Remaining integration boundary

A new complete qualification of this combined tree has not been run during
assembly. Its final PR gate must record its own commit/tree and original
outcomes. This candidate preparation does not update PR476, merge main, publish
a release package, or replace an active service.

The loader follow-up addresses the recorded Linux/proc/glibc source-replacement
and filename-cache cases within a trusted Python process. It does not establish
isolation from malicious in-process code, LD_PRELOAD, untrusted dynamic
dependencies, or every loader implementation. The original mathematical
qualification remains conditional on its stated model.
