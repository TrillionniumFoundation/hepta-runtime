# Explicit product integration through ordinary MCP

The additive workflow is
`.github/workflows/hia-explicit-product-integration.yml`. It qualifies two
explicit product routes in separate GitHub-hosted jobs. The existing audited
common workflow, Runtime Rust gates, Hepta formal gates and all of their
original required stages remain required. A successful product job does not
replace a cancelled original run or qualify the common gate by itself.

## Exact source pair and automatic entry

The workflow fixes Hepta to
`cce7a0a4e22a3e629c0470afaf6b681851d0e325`. Runtime is the actual pull request
head for a PR event and the event's immutable commit for a push. Both jobs
check out those exact sources, and Runtime uses `fetch-depth: 0` so the scalar
driver can check its required product ancestry without fetching during
admission.

Pushes to `main` and pull requests trigger the workflow when its own file,
either product driver, the corresponding controls, or its three source-byte
checker files change. Manual and reusable entry points are also available.
The job matrix sets `fail-fast: false`; one route cannot cancel the other.
Each job retains the original 60-minute upper bound.

Both routes compare the complete Hepta and Runtime catalogs byte for byte.
They build the exact selected Runtime with pinned Rust 1.95.0 and the original
locked, all-features binary command. The build records the resulting binary's
complete SHA256. The scalar driver receives that recorded digest and checks it
against the executable before and throughout qualification.

Each job performs its own fresh source cold replay with the original
180-second wall budget and three-second cleanup allowance. It does not share
a cold generation, a worker process, a private registry or a result with the
other job. For the scalar-call route this cold result is a separate same-source
prerequisite: the scalar execution backend is the explicitly selected direct
emitter and verifier, not that cold-produced image.

## The two required product routes

| Route | Actual work | Scope of a successful report |
| --- | --- | --- |
| `complete-pipeline` | Run the ordinary source producer MCP chain, preserve its complete original owners and restart replays, then run a fresh producer/MCP chain with the explicit reviewed object consumer. | The source producer remains object-only. A separate consumer uses the same-source HIA linker and executes only the reviewed fixture through sealed bytes. |
| `scalar-call` | Run both `repeated` and `depth4` examples through candidate admission, emission, scalar-call proof, evaluation and adoption; acquire a lease under a real Runtime owner, restart Runtime, replay original owners, invoke, release and observe the original refusal after release. | Actual Rust stdio MCP, configured SSH ownership and the finite `scalar-call-loaded-execution-v1` profile. It is not a claim about all language programs or a production deployment. |

The complete pipeline uses the unchanged
`tests/hia_complete_pipeline_mcp_integration.py` driver twice with separate
fresh outputs. The second invocation adds only its existing
`--execute-reviewed-object` selector. It runs after the default producer chain
succeeds, and it does not relabel the producer's
`generated_object_executed=false` field.

The scalar route uses `tests/hia_scalar_call_mcp_integration.py` and its fixed
consumer entry. Its documented source pair, binary digest, original request
identities, terminal checks, context budgets and proof obligations are
unchanged. See [SCALAR_CALL_MCP_QUALIFICATION.md](SCALAR_CALL_MCP_QUALIFICATION.md)
for the finite execution and proof domain.

Both jobs use the existing disposable SSH profile only on actual GitHub-hosted
runners. They do not manufacture GitHub environment markers on a development
machine. No production installation, host authorization or global SSH setting
is changed by a local source-control test.

## Full source-byte checks

Before and after the selected chain, the workflow independently verifies:

- The declared commit, its complete tree, the Git index, every tracked regular
  file's bytes and executable mode, and the complete path inventory.
- No source index assume-unchanged or skip-worktree flag, untracked source,
  symbolic-link component or unreviewed hard link can hide a substitution.
- The byte checker's three actual modules match raw blobs in the selected
  Runtime commit before they are imported.
- Both complete catalog files are identical.

The checker is the selected Runtime's existing `check_source_bytes`, including
its original no-follow file intake. The short-lived inspection process uses
only a fixed system search path and locale. Its isolated environment is
recorded and applies only to read-only Git/source inspection. The actual
Cargo, cold, Worker and MCP processes retain their original environments and
their own admission rules. This byte check does not grant execution permission
or qualify an execution environment.

Ignored build output is allowed by the existing source checker. It cannot
replace a tracked source file. The after check performs fresh reads; it does
not reuse a cached before result.

## Evidence and failure handling

The default complete-pipeline run has a checkpoint artifact before the reviewed
consumer starts. Final artifacts retain the original cold reports and evidence,
build log and binary digest, full selected MCP output, private original-owner
state, source checks and the separate route outcome. Hidden files are included,
and retention is fourteen days.

`slice-outcomes.json` keeps every actual step outcome. Its result cannot become
PASS from a missing, malformed, cancelled or partial consumer report. Scalar
PASS requires both complete original cases and that driver's explicit
`runtime_mcp_qualified=true`; a prior source-producer PASS cannot supply it.

The outcome always records
`original_common_gate_qualified=false` and
`replaces_original_common_gate=false`. Production activation and whole-Worker
native execution are also false. A workflow definition, local source tests or
a successful report from an older source pair is not a new native/MCP pass.

## Source controls

Run:

~~~bash
python3.14 -I -B tests/test_hia_explicit_product_integration.py -v
~~~

These controls use small real Git fixtures and the exact inline workflow
checker to reject source, index, mode, catalog and checker substitutions.
They also execute the actual outcome writer against explicitly synthetic
report fixtures. The latter tests only reporting predicates; it does not
replace an actual worker, SSH connection, MCP request, proof or native run.
