# Exact reconstruction of the original Linux d022 oracle

The original Runtime reference executable was reconstructed byte for byte from commit `d022649c64b48fb2a43263faf90103a9a8957b94`, tree `d1fde2b0f5855dc20e9a0e5791ac88aef97a759d`. The completed build and a separate full-file read both produced **24,685,136 bytes**, SHA-256 `beb253af13ab729bd8c25c96f2d4b80a2c931c905ad33559ef8997f4cabf43c7`.

This directory archives evidence. The archive commit is a successor containing these records; it is **not the source commit used to build the executable**. The source head and tree inside both original reports remain d022 and d1fde2b0. No production image was activated.

## Source, toolchain, and actual build

Both attempts began with an absent private Cargo target directory. The source export contained 5,319 files and 162,503,706 bytes. The observer checked every file's complete SHA-256, Git blob identity, and mode before and after each build, and checked that the source head, tree, and Git status were unchanged. The complete source manifest is pinned by SHA-256 `9bed5e202c06e58ac381d82174d9eb3a8256c5378430268c1c07dc7d658f22fd`.

The exact result used Rust 1.95.0, Cargo 1.95.0, two build jobs, umask 022, the locked offline dependency set, and the original release target set documented in d022's AGENTS.md:

```text
cargo +1.95.0 build --offline --locked --all-features --release --bins --examples
```

The actual build took 377.582832665 seconds; the observer, including source and image checks, took 379.413180837 seconds. The 1,200-second limit belongs to this explicit reconstruction observer. It does not replace any original release, consumer, cold, or protocol gate budget.

The report deliberately retains `original_build_environment_fully_recovered: false`. Reproducing the reference bytes establishes executable identity; it does not reconstruct every historical environment setting or recover the original role/config bundle.

## The earlier mismatch remains a failure

| Attempt | Actual target selection | Build result | Executable bytes | SHA-256 |
| --- | --- | --- | ---: | --- |
| v1 | `--bin hepta-runtime` | Build exited 0; reference bytes differed | 24,681,616 | `823dbf53e24e7317b6fa826ed0f426d973ea8888e5fbcd76f033274fc6405a21` |
| v2 | `--bins --examples` | Build exited 0; exact reference bytes | 24,685,136 | `beb253af13ab729bd8c25c96f2d4b80a2c931c905ad33559ef8997f4cabf43c7` |

The v1 report is preserved verbatim. Its 387.967997876-second build is not relabeled as passing. The v2 report captures the resulting rmcp feature fingerprint, including `client`; the evidence does not establish that one feature alone explains the complete byte difference.

## Independent readback and retained receipts

The exact image remains at:

```text
/var/tmp/hia-prepare-perf-a0c846c577cc/original-oracle-d022-rebuild-v2-bins-examples/target/release/hepta-runtime
```

A separate `file_info` read returned the same complete size and SHA-256, mode 0755, and two filesystem links. A later consumer that requires a single-link private executable must make and verify its own complete copy, while retaining the source image unchanged.

The exact start request, start acknowledgement, completed terminal receipt, original observer script, complete 10,030-byte build stderr, both original reports, and independent image metadata are included here. The terminal exited 0 with complete output, no capture error, and no automatic retry. The source-bound request used the stable key `hia-original-oracle-d022-original-release-targets-a0c846c577cc-v2`. The observer refuses to reuse its output directory; these records are not an instruction to replay an already completed start.

`evidence-index.json` pins all eight primary evidence files by full byte count and SHA-256. The three original remote files were read completely and independently hashed again when this archive was assembled. The terminal's complete output bytes were also checked against its recorded chunk hash and against the exact report identity.

## Remaining qualification work

This closes the missing **original executable bytes** prerequisite. The original 19-role/config reference bundle and its catalog relationship remain separate work. The original full protocol conformance and unified native-default build/install/recovery acceptance are not claimed by this archive. Historical failed and skipped gates remain failed or unexecuted until their own original checks actually run on a named source/product tuple.
