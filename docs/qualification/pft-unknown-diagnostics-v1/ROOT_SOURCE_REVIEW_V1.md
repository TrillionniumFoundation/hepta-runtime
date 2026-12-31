# Unknown process diagnostics: reviewed candidate

## Problem and change

The durable process owner preserved unknown launch and retirement outcomes but discarded which remote boundary failed. This candidate carries fixed diagnostic codes from capture, exit-status and JSON-decode boundaries into launch, status and retirement results and their existing audit records. It never copies raw remote messages into the new diagnostic object.

The source base is `2c23c7f0e7d4025c74fd4e06e79724c695d49fdc`. Production changes are confined to `src/mcp/runtime/jobs.rs` and `src/mcp/runtime/ssh.rs`; two sibling modules add 15 focused in-memory controls.

## Reviewed behavior

An unknown launch remains unknown and cannot be replayed. Retirement without a valid qualified acknowledgement keeps unknown historical execution and a null future-launch fence. The original request identity, helper bytes, qualification closure, locks and publication protocol are unchanged. Error messages cannot select diagnostic categories.

Standalone status and wait calls now project classified capture/decoder errors as non-authoritative `status_unavailable`, with `automatic_retry=false`. Unclassified policy, configuration and identity errors retain their hard-error behavior. The old process-read error presentation is outside this change. Internal error chains gain a wrapper; ordinary Display delegates to the original error and the new public projection selects only a fixed code.

## Validation state at publication

The complete source diff and all 15 control bodies were read. The patch was reconstructed byte-for-byte from its baseline and candidate. The original preparation freeze is `b74b8cc19875750f049a94fc5d57b2181fd751fd45e32933019d48552a8c064c`; patch SHA256 is `4fadc63215798272cadc8df2ca25833e5b924be648ec661d4a07e300d4f7942e`.

Rustfmt 1.95.0 ran once on the four isolated files with edition 2021, the repository's `hard_tabs=true`, and child-module traversal disabled. It exited 0 with empty stdout and stderr, using 0.105251 child CPU seconds. The resulting diff changes formatting and import ordering only. This is not a Cargo compilation or a passing test result.

The branch is submitted to the existing, unchanged `Hepta Runtime CI` workflow. Compilation, Clippy, isolated nextest in both feature configurations, and release/integration gates remain pending until the exact commit's authoritative CI results are observed. The local task workspace has no Rust toolchain; the separate formatter ran on the configured Mac host. No service was deployed and no historical unknown task was retried.

## Limits

The new code cannot recover error information already discarded by an older binary. A nonzero SSH exit identifies a boundary, not its underlying cause; it does not by itself establish ENOSPC, prove that a remote workload ran, or prove quiescence. No old unknown or fence obligation is closed by publishing this source.
