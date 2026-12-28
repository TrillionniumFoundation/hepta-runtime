# Rust client qualification for source-only AArch64 review

The [integration test](../tests/hia_a64_source_review.rs) uses Runtime's locked rmcp 3.9.0 client and the [isolated Hepta service](https://github.com/TrillionniumFoundation/Hepta/tree/c1ef866b8689d577167242f07666918ad9c3d7f2/experiments/hia_worker_public_f0/byte_arm64/direct/agent). The test opens two independent local stdio sessions and requests the 2025-06-18 protocol. No existing Runtime catalog or Worker command changes. The production provider and the [private SSH lifecycle](HIA_PAIR8_WORKER_PUBLICATION.md) have separate qualification paths.

## Reproduce

Use a trusted Linux x86-64 checkout of Hepta at `c1ef866b8689d577167242f07666918ad9c3d7f2`, its qualified standalone.elf seed and its Python 3.12 environment with z3-solver 4.15.4.0. Export absolute HIA_A64_HEPTA, HIA_A64_PYTHON and HIA_A64_SEED paths. The executable path may reference the Python binary inside a virtual environment. The service and seed are checked against pinned digests. Selecting this ignored test explicitly authorizes the local compiler self-test.

```sh
cargo test --locked --all-features --test hia_a64_source_review -- --ignored
cargo test --locked --no-default-features --test hia_a64_source_review -- --ignored
```

Both configurations passed with Rust 1.95.0. Initially the Python-only client succeeded while rmcp failed on tools/list with -32602. The corrected service accepts rmcp's progress token in request metadata, outside the tool argument schema.

- The default session discovers three tools, reads examples and verifies that the compiler remains disabled.
- The selected session checks both the text and structured responses. A Rust reference independently computes the complete wrapped-add and square-maximum domains. The folded program retains all 256 output bytes and saves 28 ELF bytes. A stale baseline is refused. A changed final byte gives exactly one counterexample at 255, with baseline 40 and candidate 255.
- The target is neither run nor transferred in this test. No timing, optimization-policy, SSH, production admission or adoption claim follows from this receipt. It checks interoperability through the client library. It does not add tools to the installed binary.
