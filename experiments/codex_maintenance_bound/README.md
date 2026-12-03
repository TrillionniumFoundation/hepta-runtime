# Experimental full-token controller components

This is a reviewable patch against the complete official Codex source at
`openai/codex@44918ea10c0f99151c6710411b4322c2f5c96bea`
(tree `6c4d9c247f20ef879c8572eec76798edf9e96425`).
It has **no provider admission and no qualified derived CLI**. The existing
maintenance MCP continues to refuse provider-origin trials. No model request
was made while developing or testing these components.

The retained filename `stage1.patch` now contains accounting, HTTP, durable journal and concrete transport
components, the official typed auth bridge, native Cargo lock reconciliation,
and a separate Linux inspection-only entry using the original complete CLI loop. `apply.py` verifies every one of the 5,389 upstream files, modes
and Git blobs, rejects missing/extra files, checks the exact twenty-seven-path patch,
and verifies every resulting byte against `manifest.json`.

## Frozen experiment

Both arms retain `gpt-6.1-sol` / `high`, four adaptive decision rounds,
125,000 conservative tokens per cell, 16 cells and a total ceiling of
2,000,000 tokens. Work remains 1,800 seconds with three seconds for owned
cleanup. This patch does not change the cohort, finite private oracles,
native NDU evaluator, original 11 HIA tools or versioned maintenance API.

The conservative charge includes complete input tokens (including cached
input), output tokens and reasoning output again. A documented public
Responses input-token count I and a generation cap M therefore reserve
I + 2M before any generation. This differs from the unmodified CLI's
post-usage rollout budget. Missing usage is unknown, never zero.

## Implemented boundaries

The accounting component permits only the frozen model/effort, explicit input,
disabled truncation and function/custom tools. It refuses mutable external
context and hosted inference tools, checked arithmetic overflow, foreign
completions and overlapping reservations. All four original usage counters
are required; cancellation, missing usage and a cap violation halt the cell
while retaining the reservation.

The HTTP component uses the official `AuthProvider.apply_auth` and
`HttpTransport` interfaces. It authenticates the exact count request, obtains
the complete input count, reserves tokens, authenticates the capped generation
request and then sends it once. Checks **after authentication** reject
substituted methods, URLs, bytes, compression, timeouts or unregistered headers.
The count and generation requests must have identical authentication scope.
Auth values remain only in the normal auth path and an in-memory equality
guard; they are absent from evidence and error messages.

The component bypasses the endpoint retry loop and refuses retry-enabled
provider configurations. Its default drop behavior halts the cell. It reads
the original raw SSE stream, binds the created and terminal response IDs,
model, effort and echoed output cap, and validates complete raw terminal usage
before releasing the reservation. It waits for EOF, rejects duplicate or
trailing events, preserves bounded raw count/stream evidence, and keeps the
same deadline through authentication, counting, sending and streaming.
An incomplete response at the output cap is chargeable only with complete
terminal usage.

## Official typed authentication origin

The bounded controller no longer accepts a caller-supplied auth-kind enum.
The official `AuthProvider` trait has a maintenance-only metadata method whose
default is unknown. Only the normal `CodexAuth::ApiKey` resolver branch and
`provider.api_key()` branch produce the typed API-key wrapper; the underlying
official bearer-header implementation is unchanged. Arbitrary Bearer headers,
Header auth, ChatGPT, PAT, agent identity and unknown implementations do not
become API-key authority. Empty/whitespace keys are not admitted.

The controller checks this type at construction and before and after each auth
hook. A type change during generation preparation keeps the synced reservation
and prevents sending. The actual API-key and dummy ChatGPT constructors, header
and generic bearer variants, configured-key branch and mode-change controls
execute in the original API and model-provider test projects. They contain only
fake in-memory placeholders and read no real credential store. A typed origin is
not proof that a provider accepts a key or the frozen model.

## Durable cell custody

The Linux HTTP path now requires a private durable `CellJournal`. Its identity
binds the campaign/cohort, task/parent, public requirement, private oracle
authority, runtime source, derived executable, native evaluator and arm.
The constructor enforces the frozen model/effort, 125,000 tokens, four feedback
rounds and 1,800+3 seconds. Only eight task indices by two arms are nameable.

Claim files use exclusive creation and private permissions. Claim and parent
directory are synced before network access; every request, reservation,
completion and halt is appended and synced. Generation can begin only after
the full reservation is durable. A second owner cannot claim the same cell.
Symlinks, hard links, replacement, truncation, malformed records, changed
identity and illegal round transitions fail closed.

Recovery independently replays the original accounting rules and never grants
generation permission. An existing claim is not a new allowance, even after a
successful completion. This deliberately prevents a crash or restart from
quietly rerunning a paid trial. The native crash control launches the actual
Rust test binary, syncs a reservation and exits with code 73 before normal
cleanup; the parent confirms the 5,000-token reservation and refused reclaim.

The inspection entry now requires **one frozen campaign directory and the complete
sixteen-cell authority**, binds the actual executable hash and carries the original
MCP preparation clock into the 1,800-second deadline. It only captures an original
request and refuses every provider send. Paid execution and a new campaign are not
admitted by these controls; local fixtures remain explicitly offline.

## Concrete final HTTP send

A concrete `BoundTransport` is now wired to the controller factory. It uses a
fresh reqwest client with HTTPS required, redirects and retry policy disabled,
HTTP/1 only, no idle connection pool, no automatic response decompression and
no tracing-header injection after authentication. It does not read credentials.
The last send boundary verifies the registered endpoint/method, exact canonical
JSON, model/effort, output cap, disabled truncation, auth scope and remaining
timeout. Counting responses and streamed evidence remain byte-bounded.

Nine controls use actual loopback HTTP/TCP servers. They prove that a 307
does not reach its destination, 401/429/503 are single attempts, a fully
received request followed by disconnect is not replayed, canonical JSON/auth
scope and original SSE bytes survive the real transport, oversized count
responses stop, and a production client refuses HTTP/loopback. These servers
contain no model and use only explicit fake credential placeholders.

### Historical native lock reconciliation and source closure

The first whole-source check after testing correctly held: native Cargo had
changed `codex-rs/Cargo.lock`. The frozen release source's lock still names
132 local workspace packages as 0.0.0, while its workspace version is 0.144.1.
At that checkpoint the native Git diff changed **only those 132 version lines**.
Stage 6 additionally records three native dependency edges to dependencies already
in the workspace: codex-api to libc and sha2 0.10.9, and codex-exec to codex-api.
No external version or checksum was substituted.

The Stage 4 native-generated lock was the tenth explicitly registered path:
364,361 bytes, SHA256
`3e1588323284356881cc454122e1e4fd256226ae112351b0303d1ef115626e24`,
Git blob `173a27efa835799dabde317aacbaf1b91ee43ff7`.
The original lock and the first HOLD remain separately identified. The patch
uses the actual native Git diff, not a reconstructed dependency resolution.

The new gate verifies all 5,389 upstream members and all registered new source
members, runs the original `just test -p codex-api --locked`, then verifies
every source byte again. Both source reports are byte-identical. CI applies
the same checks after formatting and after tests. Earlier hosted control
passes remain control results; they did not yet have this end-of-run source
closure gate.

## Actual controls and retained failures

| Gate | Actual result |
| --- | --- |
| First Desktop accounting controls | 16 passed, 136 filtered out; 1,069.963 seconds including initial dependency compilation |
| First hosted full codex-api project, run 47037744024 / job 144018092077 | 152 passed, zero skipped |
| Desktop accounting + HTTP full codex-api project, job 1a23a4f6c3d-e37d-287a | 172 passed, zero skipped; 18.867 seconds including incremental compilation |
| Initial HTTP controls within that full project | 20 passed: auth mutation, identity changes, count refusal, single attempts, cancellation, drop, raw usage, response binding, stream failures and deadline |
| Desktop durable journal + HTTP full project, job 1a23a5f7336-e37d-298b | 188 passed, zero skipped; 16.860 seconds including compilation; 16 accounting + 23 HTTP/integration + 13 journal controls |
| Desktop concrete transport full project, job 1a23a6cce65-e37d-2a70 | 198 passed, zero skipped; 75.471 seconds including compilation |
| Desktop full-source → locked tests → full-source, job 1a23a79d35b-e37d-2b6c | All three gates passed in one execution; 198 tests, zero skipped, 9.743-second test command; identical before/after source receipts |
| Hosted concrete transport and full source closure, run 47047049931 / job 144049304437 | Entire job passed: original complete formatter, 198/198 tests and both post-format/post-test full-source checks |
| Desktop typed auth original full API + model-provider, job 1a23a82bd0a-e37d-2c1e | 261/261, zero skipped (201 API + 60 model-provider); test command 282.120 seconds including first model-provider dependency compilation; complete formatter independently failed for missing uv |
| Desktop typed auth patch reverse-check → source → locked two-project tests → source, job 1a23a8b61ba-e37d-2cf1 | All four checks passed in one execution; 261/261, zero skipped; test command 5.681 seconds; before/after receipts SHA256 5ea06862d7f13cad8f0c0e1bc3fb34a316b89d8328da4ca2162cfc5d54249095 |
| First hosted complete formatter | Failed because the Bazel/Starlark group lacked DotSlash |
| Next hosted original formatter and full project, run 47041531191 / job 144030797397 | Entire job passed; actual DotSlash + uv installation, all formatter groups and 172 project tests passed |
| Desktop complete formatter | Failed because the Python groups lacked uv; Rust/just/Bazel groups completed |

The workflow installs the **same pinned DotSlash action used by the
frozen upstream setup-ci action**, alongside real uv 0.9.26. No formatter
group is bypassed. The workflow always preserves evidence and still runs
the original full project tests after an independent formatter failure.
Evidence-only updates do not trigger a redundant recompilation.

Original logs and reports are under `evidence/`. The first Desktop report
had a Git-blob metadata producer defect: it used a literal escaped NUL
prefix. Its SHA256 values and test results were valid; its `git_blob` fields
were not. The original report is preserved verbatim, and the separate
metadata correction records both actual `git hash-object` and an independent
NUL-prefixed SHA1 calculation. The new HTTP report uses both checks correctly.

The failed public dependency downloads remain failures: an earlier Desktop
uv installation timed out, two Mac PyPI attempts did not produce a qualified
artifact, and a Mac official GitHub release download timed out after 150
seconds. They are not counted as formatter success or model work.

## Actual original CLI ingress

The separate `codex-maintenance-inspect` image calls the original
`codex_exec::run_main` and its in-process app-server. Normal rules, permissions,
authentication storage and CLI argument handling stay in that original loop.
A mandatory private authority prefix binds all sixteen slots, the frozen cohort,
source/requirement/oracle identities, native evaluator, actual self-image and
original monotonic cell clock. Failed activation cannot fall back to normal
inference. Both model and effort are fixed before startup.

The shared Responses HTTP ingress records the actual fully constructed request
before authentication or transport. It keeps complete original bytes, complete
tools and an independently hashed receipt. Only the two explicitly documented
delivery metadata fields are removed from a separate count-admissibility copy;
the original request is never rewritten. Ordinary HTTP, Responses WebSocket,
realtime WebSocket and file upload paths are refused when this profile is active.
The entry makes zero input-count and generation requests and never calls
inspection a maintenance trial.

The independent reader under `inspection/` requires all eight complete,
source-bound MCP tool schemas in the captured model input, the actual ELF,
the complete 5,389-file upstream source closure and unchanged registered
components. Its eleven controls and positive real source/native admission passed.
Actual original-CLI capture is a separate gate and is pending at this checkpoint.

Desktop executed all three original projects, including the original CLI
integration suite: **398/398 passed, zero skipped and no flaky retries**.
The original five-session resume test passed in 40.699 seconds under its unchanged
60-second timeout. Test concurrency was explicitly eight; no test was filtered.
The test command took 98.380 seconds including compilation, with complete owned
cleanup in 0.047 seconds. Rust source inventories before and after were identical.
The original complete formatter's five groups all passed in 194.313 seconds.

The distinct debug ELF is 1,111,069,440 bytes, SHA256
`40b91e45eaee9c6d36fe18c6df67625b0dd5b6061f17616161f3c49c10e65b30`.
This is a source-bound inspection build, not the public 0.144.1 release image
and not a qualified paid-execution CLI.

All failed predecessors remain in `evidence/`: the first three-project run
passed 397 of 398 with a flaky synthetic deadline and two original resume
timeouts; the next attempt hit a development harness file-size ceiling during
linking. The synthetic deadline now uses paused Tokio time so filesystem sync
latency cannot expire it before reservation. The development binary ceiling
was corrected without modifying any product, model-cell, child or wall budget.

The two original `just bazel-lock-update` attempts remain HOLD: one reached the
original 1,800-second limit and one could not connect to its daemon in 120 seconds.
A separately recorded native Bazel 9.0.0 `--batch` run then passed the same lock
calculation in 607.592 seconds with complete owned cleanup. The actual lock bytes
were unchanged (SHA256 e2fd8f0428ddfb915fad7decbed3d99e9d1298763572299a2cf52384b8933baa),
so no synthetic lock edit is added. The two original daemon attempts remain HOLD.

The [official ChatGPT contract audit](../../docs/HIA_MAINTENANCE_CHATGPT_BOUND_AUDIT_20261203.md)
distinguishes the public plan API's documented unsupported cap/truncation fields
from the historical Codex backend's unknown support. A key-shaped configuration
slot and typed resolver origin do not attest the endpoint's credential contract.

## Remaining admission work

These private modules are not an end-to-end budget claim. Before a real cell:

1. Complete the actual inspection-only CLI capture and independent schema readback.
   The build, component tests and source closure alone do not prove this.
2. Add the explicit execute controller to the same frozen campaign authority.
   Recovery remains read-only and must never create a substitute trial directory.
3. Wire the concrete bounded client through the original complete model loop
   under that single authority, preserving the alternate-path refusals and
   proving retry, auth-recovery, compaction and cancellation behavior.
4. Connect complete raw evidence and actual costs to the maintenance ledger,
   freeze a distinct executable hash/profile for both arms and test the
   original rejection controls.
5. Establish a configured provider that serves the frozen model and the
   complete count/cap/usage contract. Desktop ChatGPT login alone does not
   establish a standard Responses API identity. The separately inspected
   existing local Responses route fixes a different local model, has no
   input-token count route and permits internal regenerations. It cannot
   supply the frozen experiment as configured. No network/model probe was
   used to reach this source-level conclusion.

The public API capability is conditional on its documented contract. Nothing
here establishes support or rejection for the distinct historical
`backend-api/codex` route.

## Reproduce the no-model component gate

From a clean checkout of the frozen upstream source:

```text
python experiments/codex_maintenance_bound/apply.py --source /path/to/codex --output /path/to/evidence
cd /path/to/codex/codex-rs
just fmt
just test -p codex-api -p codex-model-provider --locked
```

Run the applier with `--verify-applied` into fresh evidence directories after
formatting and after tests, as the workflow does. Use the exact tool versions in the manifest. This is the original project's
formatter and test runner. Fake auth/transport fixtures contain only explicit
offline placeholders, make no provider request and do not read credentials.

The first actual original CLI inspection returned SIGXFSZ before ingress;
its empty stdout/stderr, durable claim and original 76.695-second call remain
recorded as HOLD. The independent reader now uses official per-cell persistent
SQLite/log directories under the same limits. Its fourteen controls pass; a
new actual capture must still pass, and all paid model cells remain disabled.


## Actual original CLI capture and exact HOLD (2026-12-03)

The per-cell persistent-state profile completed an actual original Codex loop in 1694.543823977 seconds, including 0.000870906 seconds of confirmed cleanup. Its independently frozen ELF remains `40b91e45eaee9c6d36fe18c6df67625b0dd5b6061f17616161f3c49c10e65b30`. It returned the guarded refusal before any count or generation. The complete original 39,120-byte request and 40,407-byte ingress receipt were actually captured and independently read. Their identities, private custody paths, complete CLI output, and original HOLD report are retained under `evidence/stage6-inspection-v2-*`.

This is **not a qualified request**. The frozen model string is present, but the original wire's `reasoning` is null. The original CLI explicitly reports unavailable model metadata. The eight MCP functions appear inside the actual `mcp__hia_maintenance` namespace, alongside six builtin functions and cached web search. Seven of the eight parameter schemas lose constraints during the official CLI's typed JSON Schema conversion. The complete per-field comparison is retained. No namespace was flattened or substituted in the saved original.

The reader now reports all four independent blockers without crashing on null reasoning. Its 23 no-provider controls passed in 0.794561274 seconds; an independent read of the retained actual request still returns HOLD. These observer changes grant no inference, usage or model capability. All 16 real cells remain disabled.

The public [input-token-count API reference](https://developers.openai.com/api/reference/resources/responses/subresources/input_tokens/methods/count) includes namespace tools. Therefore the current flat-only experimental count allowlist is a local implementation gap, distinct from the [public ChatGPT plan API's unsupported output-cap/truncation contract](https://developers.openai.com/siwc/token-sharing-open-source/preview-limitations) and from the untested historical backend route. No authenticated count or generation probe was made.

One ordinary original CLI directory query ran once on Desktop with its unchanged local authentication and returned four model entries; only `gpt-5.6-luna` was visible. This is read-only catalog evidence, not a P1 model substitution or inference-capability test. The wrapper's tuple postprocessing error and subsequent read-only reconciliation are preserved. P1 remains `gpt-6.1-sol/high`.

The separately retained [stage7a pending source](stage7a_pending/README.md) adds maximum-remaining reservation and durable-before-release ordering. All six new controls passed, but its full original three-project gate is 403/404 with one original resume timeout. The original revision-six 398/398 gate and the failed 403/404 attempt remain retained. Revision seven below separately qualifies their complete composition after the local fixture transport was made explicit; the earlier failure is unchanged.

## Complete revision-seven source composition (2026-12-03)

Revision seven contains the maximum-remaining adaptive controller, durable-before-release ordering, exact registered namespace profile, and the original resume test's explicit local HTTP SSE fixture. The patch now has exactly 27 paths. No shared CLI fixture, production provider default, existing assertion, five-session request sequence, sleep, per-test timeout or retry count changed. Only the five subprocesses in the original cwd-filter test disable plugin synchronization and choose the already-running local SSE server with WebSockets disabled.

The complete original three-project gate ran from one composed source tree: **408/408 passed, zero skipped and no flaky retry**, with the original 60-second per-test limit and eight test threads. The previously failing resume test passed in 27.391 seconds; nextest took 132.192 seconds. Compilation plus the test command took 1095.654774594 seconds, followed by 0.033032133 seconds of confirmed owned cleanup, within the original 1800+3 budget. The complete formatter and original scoped fix also passed. All 5,404 tracked and registered source files had the same inventory before and after, and the old frozen inspection image remained byte-identical. See [the complete source-gate receipt](evidence/stage7-combined-gate.json).

The original combined predecessor remains **407/408 with one timeout**. The earlier transport observation remains **launch_unknown**, was not replayed, and grants no qualification. A distinct explicit-HTTP diagnostic captured the same five actual local POST requests and finished with owned cleanup inside 60+3 seconds. These failures and diagnostic boundaries are retained beside the new gate.

This closes source composition only. The inspection executable built and frozen from these exact bytes remains inspection-only. The actual captured original CLI request still has null reasoning, extra builtins/hosted search, and seven MCP schema losses. The controller still needs execution integration across every inference route and a configured provider contract that serves the frozen model with exact count, output-cap and complete-usage semantics. Actual input-count requests, model requests and maintenance trials remain zero; all 16 paid experiment cells remain disabled.
