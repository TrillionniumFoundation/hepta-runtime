# Experimental full-token controller components

This is a reviewable patch against the complete official Codex source at
`openai/codex@44918ea10c0f99151c6710411b4322c2f5c96bea`
(tree `6c4d9c247f20ef879c8572eec76798edf9e96425`).
It has **no provider admission and no qualified derived CLI**. The existing
maintenance MCP continues to refuse provider-origin trials. No model request
was made while developing or testing these components.

The retained filename `stage1.patch` now contains accounting, HTTP, durable journal and concrete transport
components, the official typed auth bridge, and the actual native Cargo lock reconciliation. `apply.py` verifies every one of the 5,389 upstream files, modes
and Git blobs, rejects missing/extra files, checks the exact fourteen-path patch,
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

The original driver must still freeze **one campaign directory and the complete
sixteen-cell authority**. Merely presenting an arbitrary new directory is not
an experiment identity. This module is a component of that future admission
path, and its local fixtures are explicitly offline.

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

### Native lock reconciliation and source closure

The first whole-source check after testing correctly held: native Cargo had
changed `codex-rs/Cargo.lock`. The frozen release source's lock still names
132 local workspace packages as 0.0.0, while its workspace version is 0.144.1.
The complete native Git diff changes **only those 132 version lines**. No
external crate version, Git source, checksum or dependency edge changes.

This native-generated lock is now the tenth explicitly registered path:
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

## Remaining admission work

These private modules are not an end-to-end budget claim. Before a real cell:

1. Connect the verified official typed-auth bridge to the distinct CLI entry
   and every original inference call site. Typed origin alone is not provider
   or complete CLI admission.
2. Bind the implemented durable journal to one preregistered campaign directory
   and all sixteen complete cell identities. Recovery remains read-only and
   must never create a substitute trial directory.
3. Wire the verified concrete client through the original complete model loop,
   and cover or prohibit WebSocket, auth-recovery, compaction, memory and every
   alternate inference path.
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
