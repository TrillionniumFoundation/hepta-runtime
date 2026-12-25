# Read-only runtime deployment audit

Direct authenticated loopback MCP observations show that the current live Mac
controller actually lacks the eight newer WSP tools. This is a server/source
gap, not merely stale connector discovery. An isolated Linux runtime built
from the newer source executes all eight successfully, as recorded in
[SHADOW_MCP.md](SHADOW_MCP.md).

## Observed controller and release

The launch configuration selects
`/Users/REDACTED_OPERATOR/.local/lib/hepta-runtime/current/hepta-runtime`. The `current`
symlink resolves to the local successor release
`09464736e815-macos-arm64-launch-retirement-f581-v3`. The selected disk executable
is 17,135,680 bytes, SHA256
`ab55d57ae179ef06badb39e1c4e0f51474b54311e8805787e8823ed5c05d0741`.
Its reported version is `hepta-runtime 0.1.0`; that version string alone does
not identify which WSP features were built.

The release manifest binds base commit
`09464736e815940ee4c5bf91d36f6c84a3faee2c`, source entries and artifact hashes.
It was compiled with Rust `1.98.0` using a locked all-features release build.
The manifest SHA256 is
`bf6cfcc683f242345a09d3db0637fa064a4c7786e449ba582457273b04170a2c`.
Its source manifest has no entries for ridge, Bellman, guard, continuation
certificate, semantic replay, semantic certificate, or cohort modules.

This successor includes a local `process_retire_unobserved` management change.
It is not equivalent to an unmodified checkout of the base commit, and
replacing it blindly with current main could drop deployed local behavior.
The audit did not alter that release, launch configuration, policy, credentials,
or running process. Disk source/artifact bindings are not a proof of every
in-memory executable page.

## Actual MCP observation

An existing credential was used only in memory for the already configured
loopback service. No credential value was printed or retained in these
receipts. The direct audit job was `1a23fb5f2b6-e37d-80e4`.

| Request | Observed response |
| --- | --- |
| `initialize` | HTTP 200, SSE, server `rmcp 3.4.1`, protocol `2025-11-25` |
| `notifications/initialized` | HTTP 202 |
| `tools/list` | HTTP 200, 114 tools, no next cursor |

The complete tools/list body was 721,431 bytes, SHA256
`f4c7bc5122ea814ba10691a5e8d1eeb940d53d23b25ed0d1dcfa3c85ec61f55f`.
Its weight tools are `weight_artifact_patch`, `weight_artifact_restore` and
`weight_linear_forward`. All eight operations in the shadow qualification
table are absent. The older `rea_inspect_model`, model-session tools, and
`rea_read_model` are present.

The first observer implementation did not skip an empty SSE priming event and
failed to parse that event as JSON. The corrected observer skipped empty SSE
records and obtained the successful complete response above. That client-side
parse failure is not counted as a server failure or a missing tool.

The supporting sanitized observations, source hashes and durable job IDs are
in `deployment-readonly.json`. A connector cache refresh cannot add methods
missing from the server's own complete tools/list.

## Platform and migration requirements

Current main's mutation paths are deliberately Linux-qualified:

- `weight_artifact.rs::rename_exclusive` uses `renameat2(RENAME_NOREPLACE)`;
  non-Linux publication refuses explicitly.
- `weight_artifact_cohort.rs::apply_with_roots` also requires Linux and uses
  the same exclusive publication primitive.
- `weight_guard_journal.rs` implements its durable owner protocol only under
  `cfg(target_os = "linux")` and refuses elsewhere.

The guard journal binds exact requests and named source fingerprints, holds
descriptor-relative directory access and locks, and publishes private files
and directories with synchronization and exclusive rename. A Darwin port must
preserve those guarantees, not emulate no-replace rename with an existence
check followed by an overwriting rename. Artifact publication also has
path-based parts; this audit does not claim that every operation is already
descriptor-relative.

Consequently a Mac rebuild alone would still fail publication and guarded
rollback. An operational migration needs either a qualified Linux controller
route for these native operations or a separately qualified Darwin owner
implementation. Runtime policy is installed through `OnceLock`; this audit
found no supported hot reload that can add compiled Rust methods without
replacing a process.

The minimal remaining deployment work is to preserve the deployed successor
changes, select and qualify an OS-capable release, bind the intended checkpoint
and norm profile to actual evaluation rows/objectives, and perform a separately
authorized service migration with its own recovery check. None of these steps
is implied by accepting a synthetic inference artifact. The completed Linux
shadow makes the available execution path concrete while leaving the existing
service intact.
