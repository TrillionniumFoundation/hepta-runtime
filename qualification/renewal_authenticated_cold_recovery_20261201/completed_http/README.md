# Completed public F32 transaction: authenticated cold HTTP reconciliation

**DRAFT; not executed.** This source adds one bounded public lifecycle control around
an existing, already compiled Runtime release. It does not patch Runtime, install a
service, use a production credential, run a checkpoint, or change the registered
Fixed-B numerical source.

## The precise missing evidence

The completed registered-v2 experiment established 31 gates for the original
fit53/world48 checkpoint, including recovery after deleting source files while
the original stdio server was still alive. A new default stdio server was then
correctly denied. Those observations did not establish recovery after a new
server authenticates the same operator credential.

The release already has a narrower public F32 session route. This control joins
that real byte transaction to the real HTTP credential middleware and to three
sequential owned server processes. No test-only authority, fabricated journal,
direct Rust helper, or caller-supplied owner is used.

| Stage | Actual planned operation | Required evidence |
|---|---|---|
| A initial | Open the new public safetensors fixture, prepare once, roundtrip once | Original JSON/SSE responses; complete candidate and inverse bytes; completed journal; fresh restored readout |
| Stop | Send SIGTERM only after the completed request, wait4 the exact process, require P_ALL ECHILD | Original PID/pidfd launch and stop receipts; no running writer before a successor |
| Source removal | Remove only this control's workspace fixture | Original source digest and retained session/journal/artifact inventory; source path remains absent |
| B foreign | New server, new valid credential, same recovery request | Native refusal and unchanged retained file contents/modes |
| A cold | New server, original credential, original recovery request twice | Equal authority/journal/artifact identities, full inverse byte equality, no candidate republish, unchanged original journal |

The three servers use the same exact RuntimeConfig and effect-fence record. They
share no in-memory MCP session. The server middleware independently authenticates
the token in each HTTP request. The test holds the controller generation fixed;
it does not qualify a v4-to-v11 administrative writer handoff.

The foreign result must be an MCP error containing exactly one instance of the
fixed release's `rea_model_session.rs::validate_manifest` scope-refusal phrase.
An unknown tool, malformed input, missing journal or arbitrary error does not
pass. Because the request, whole retained manifest and RuntimeConfig remain
unchanged and the original credential subsequently succeeds, this checks the
credential boundary rather than an unrelated refusal. Only hashes of the error
are placed in an aggregate; the complete response remains in private evidence.

## Public fixture and computation

The layout and values come from the existing public
`src/mcp/rea_model_session_weight_tests.rs::fixture` at Runtime source
[`72782bc224f14bf827adf6d6b06ae28bfe91282b`](https://github.com/TrillionniumFoundation/hepta-runtime/blob/72782bc224f14bf827adf6d6b06ae28bfe91282b/src/mcp/rea_model_session_weight_tests.rs).
It contains a 2-by-2 F32 identity readout matrix, a separate F32 bias
`[0.5, -0.5]`, and a protected F64 `physics` value `0.25`. One public edit changes
the first matrix word from `1` to `2`, with a fixed exact radius of `1`. There is
one input `[1, 2]`, a squared-error target `[2.5, 1.5]`, no training, and no
selection. The complete newly serialized original and candidate hashes are
frozen in `PROTOCOL.json` before execution.

The planned successful path contains five tiny public readouts: the original,
candidate and fresh restored readouts in the roundtrip, followed by one fresh
restored readout in each recovery. Preparation makes no forward call. These are
real computations if executed, not zero-cost metadata. There are no original
models, H/encoder calls, graphs, DP calls, optimizers, solvers or study draws.
Two fresh private credential draws are unrelated to scientific sampling; a
credential collision refuses the whole control without redraw.

## Ownership and resource closure

The original qualified P_ALL supervisor is vendored byte-for-byte (12,828 bytes,
SHA-256 `1d7f22368b547c8bdf573502e53c019b8f64453de64394904d87de87dbfd9e1a`).
It owns one worker process group. All HTTP servers remain in that group. The
worker separately becomes a subreaper and must prove ECHILD before each next
server. A failed or unknown stop prevents the successor. The external waiter
observes one owner with wait4; it does not supply cleanup authority.

The worker uses a 45 CPU-second observed budget and a 150-second wall budget;
its process CPU limits are 45/50 seconds. Each of the at most three servers
inherits a smaller 10/12-second CPU limit. The unchanged supervisor applies a
180-second run deadline and 15-second cleanup window. Whole-owner successful
completion additionally requires at most 90 measured CPU seconds and 210 wall
seconds. These are distinct layers, not an assertion that a per-process RLIMIT
is a global CPU counter. The outer owner's own soft CPU limit is 15 seconds,
with the old hard ceiling retained so its child can apply the qualified
supervisor limits. Unknown or exceptional costs stay explicitly incomplete.

Each regular evidence file is bounded, the complete private ZIP is at most
32 MiB, and admission requires at least 128 MiB available on the actual output
filesystem. New outputs are create-only siblings of the source directory. No
historic evidence, service, key, journal or workspace file is removed. Only the
new public source fixture and, after complete success and reaping, the two new
temporary credential files are removed as specified by the control.

Whole wait4 CPU includes waited descendants. The worker's and server's detailed
cost records are nested and must not be added to that whole value. The final
receipt/observer tail is reported with its actual measurement boundary.

## Evidence and secrecy

Every request is persisted before submission. Every complete or partial HTTP
response is retained verbatim, with a bounded receipt; authentication headers
are not persisted. Raw errors and negative results are not rewritten. The
archive is created only after the qualified owner proves that no writer remains.
All included files are scanned for the two actual token values, which are
excluded from the ZIP. Successful credentials are deleted only after the last
writer has been reaped; a failed-prefix credential is retained privately for
possible explicit investigation. Unknown cleanup prohibits directory traversal
and packaging. Full raw files remain available even if packaging fails.

The local packager verifies every original ZIP member and its whole disk bytes.
That is explicitly a packager self-check, not the later independent readback.
Success requires the formal external owner result, all control gates, full raw
archive verification, and later independent readback. A claimed `COMPLETE` in an
inner JSON document alone supplies no permission or proof.

## What this result could and could not establish

If it passes, it establishes **completed public F32 artifact reconciliation by a
new HTTP process under the same verified operator credential**, with workspace
source absent and retained session data intact. It also establishes denial of a
different valid credential on that exact join. The credential is an operator
credential, not an independently attested ChatGPT user, account or human.

It does not establish interrupted publication recovery, sudden power loss,
durability on failed storage, hostile same-UID isolation, old-stdio inheritance,
new Fixed-B cold recovery, live deployment rollback or model quality. It does
not delete the retained session snapshot. Recovery deliberately performs a
fresh tiny restored readout rather than claiming that every operation is a
byte-only no-op.

The release binary has no authenticated production publication-phase barrier.
Its relevant failure hooks are compiled only in tests. A timing delay followed
by SIGKILL would not prove where publication was interrupted and is therefore
not part of this control. A separately reviewed release observer/barrier and
qualified interrupted-prefix control remain necessary for that second claim.

## Existing evidence is not rerun

The exact root ELF is 29,189,264 bytes /
`4d51ff7a1361b8dac765ff83e9488e36871aa0a8d3bdff716102b8ded086dfb8`.
Its already completed build, four-plus-one controls, five-graph numerical parity
and registered-v2 original transaction are prerequisites or context, not
experiments repeated by this script. The original registered result is retained
at [`9ec7bded050e9b75892e2a1ab5caa9e110ec2564`](https://github.com/TrillionniumFoundation/hepta-runtime/tree/9ec7bded050e9b75892e2a1ab5caa9e110ec2564/qualification/renewal_registered_v2_actual_20261201/evidence/actual_20261201).
That result's `quality=false` and all historical negative quality results remain
unchanged. No outcome here grants production adoption.
