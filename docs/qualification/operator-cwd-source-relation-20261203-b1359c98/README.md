# Operator initial cwd: historical source input composition

The actual #319 source-custody job stopped before native execution because
`src/mcp/runtime/config.rs` no longer matched the historical reader's fixed
reference relation. The original 12-reference controls returned three failures
and one error. The native preparation failed at the same source boundary.

Original evidence:

- [Historical source controls, run 47078148435 / job 144154719981](https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/47078148435/job/144154719981).
- [Native preparation, run 47078148849 / job 144154722668](https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/47078148849/job/144154722668).

## Exact input relation

This change is a child of immutable Runtime
`21f9ebb2758e807a925170317cea5ad3c9c6bf25` (#319). It preserves that commit's
production admission policy and the new Rust execution controls.

The new relation authenticates the entire `config.rs` / `config_tests.rs`
pair at #319 and at its exact R6 parent
`79cd6acdc6a412152a8fc80cc12097d1122a57f0`. Both file lengths, SHA-256 hashes,
Git blobs and modes are fixed. An incomplete pair, an unknown source or mode,
a redirected path, a changed self-described relation and terminal drift are
refused. The complete inverse and forward edits must reproduce both full
files exactly.

Only the separately owned historical input directory receives the previous
R6 pair. Current Rust validation and deployment retain the operator initial
cwd restriction. The original historical profiles, reference inventories,
commands, qualifications and budgets are unchanged.

The preparation receipt has schema
`hepta.runtime.native-preparation-source-map.v5` and carries the exact
operator-cwd relation alongside the existing workflow, product and catalog
relations. Receipt verification and complete source transport re-read it.
A historical source pass does not qualify the new operator policy or an
installed native service.

## Actual validation

On the named ROG host, the original 35 preparation controls plus seven new
pair/refusal controls passed: **42 passed, no skips**. The original complete
source transport controls also passed: **16 passed, no skips**. Durable job
`1a23b60d0ad-e37d-3f32` ended with confirmed exit zero and complete retained
output. The exact source blobs, times, output hashes and workspace are in
`validation.json`.

The unchanged six-stage historical source workflow passed as original
job `1a23b628f22-e37d-3f60` in 346.456647 seconds, within the same
600-second enclosing budget. The 7 writer, 9 current and all 12 original
reference controls passed with no skips. Cleanup confirmed ECHILD with no
remaining children or errors in 0.011155 seconds within the original
three-second limit. All 13 result/stdout/stderr files and both complete
control logs are preserved byte-for-byte as UTF-8 text in
`complete-text-evidence.json`, with their original sizes and SHA-256 values.

A separate agent independently reviewed the five helper/relation/test
changes and the inherited two Rust files at implementation commit
`4ab6bb6d10134057c512b24da5e38ed149008c97`, with no blocking finding.
That review did not repeat the actual control executions. Completion
evidence is published on a separate successor branch while #321's original
CI remains active, preserving those invocations.
An unknown earlier file-apply launch is retained without replay; read-only
observation found no remote job directory or unit, and no source change.
The subsequent reversible write used its own exclusive guard.

This branch leaves the Hepta delivery tuple and all business MCP execution
budgets unchanged. Full exact-source CI, current native installation, all
eleven tools, adoption/rollback and cold recovery remain separate actual
execution requirements.
