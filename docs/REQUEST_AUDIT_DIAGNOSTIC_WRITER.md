# MCP diagnostic writer isolation

The production MCP subscriber previously wrote stderr on the thread that
emitted each tracing event. Audit diagnostics also drained their bounded event
queue synchronously at API boundaries. A full stderr pipe could therefore hold
a request or its durability worker after the actual operation had returned.

## Actual original-image reproduction

A private stdio controller used the unchanged installed image with SHA256
`1fa85d79460cdd926562f731ea8dfb949d8639fad40a1f872bd8bedffac7a3fc`.
Both cases filled its real stderr pipe, then called `effective_config` against
an intentionally refused private audit directory. With audit tracing disabled
and enabled, neither returned within the new five-second observation window.
After releasing stderr, their original dispatch-refused replies arrived after
353250 and 432458 nanoseconds. The complete report is 4639 bytes with SHA256
`9cb93b6ffe4aef49fe473ffc7df679b4368d0ecbaacf30dc148d701527f17606`.

This reproduces generic logging backpressure; it does not isolate an audit-trace
only cause. The original report correctly has `causal_pair_observed: false`.
It does not establish the installed controller's actual trace configuration,
production backpressure or the cause of any earlier transport delay.

## Implementation

`mcp_logging.rs` gives the CLI subscriber one dedicated writer, at most 256
queued lines and an 8192-byte UTF-8 bound per line, including its newline and
explicit truncation marker. Callers format bounded message-only diagnostics
and use `try_send`. A full queue increments a dropped counter, which the writer
reports when it can resume. Writer startup failure, a disconnected receiver
or a broken stderr pipe never falls back to synchronous request-thread writes.
Level filtering and the original message-only representation remain.

The audit diagnostic buffer independently has one fixed writer, its existing
256-event bound and one coalesced wakeup. Its API `flush` only requests a drain;
it never invokes an arbitrary subscriber on a request or durability worker.
This also protects library embeddings with a blocking subscriber. The writer
uses the process subscriber at emission time, so early initialization does not
permanently capture an empty subscriber. Existing closed diagnostic vocabulary
and privacy rules remain.

Diagnostics are best effort. Queue admission is not a delivery acknowledgement
or a durable audit barrier, and process exit can lose queued messages. The
original durable audit, result identity, cancellation and replay semantics are
separate from these optional diagnostic queues. Disk synchronization and audit
coordinator waits still require their own latency qualification.

## Verification contract

The old three privacy controls moved out of the production file to sibling
tests. Added tests block actual tracing subscribers and writers, fill the
queues, check exact dropped counts, preserve valid bounded UTF-8 and keep a
current-thread Tokio timer running. A real `begin_with_read` call must return
its original admission refusal while its diagnostic subscriber remains blocked,
without publishing a request archive or exposing the private path. These
process-global controls use the repository's pinned nextest isolation and
must not be grouped into one `cargo test` process.

`tests/check_mcp_diagnostic_backpressure.py` repeats the actual full-pipe stdio
experiment against a source- and SHA-bound built executable. Both tracing-off
and tracing-on cases must return the same refusal within five seconds before
the test drains stderr, then exit cleanly on EOF. The request send and receive
share one absolute deadline. A refused one-byte write proves that even a short
warning cannot fit in the pipe before the call. The collector drains both
streams to EOF and requires exactly the initialize and tool response frames.
Complete stdout/stderr,
private configuration pins, elapsed times and any cleanup failure are retained.
A successful helper test is not a substitute for this actual MCP endpoint gate.
The full original Rust feature-domain and release gates remain required.
