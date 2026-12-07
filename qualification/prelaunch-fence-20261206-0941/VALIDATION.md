# Validation record and limits

This research branch fixes an operator launch/cancellation race at base 0d6496483b0119bc8a55ee08779ac4e4d4ec0366. It is not a deployment and does not alter any existing unknown job.

## Executed

- macOS Python 3.14.3: full extracted production START/runner helpers, 21/21 passed, 1.551203291863203 s. Runtime job 1a24e4cc1a9-e37d-15cbd reached succeeded/exit 0 with complete durable stdout and empty stderr. This first fixture version is retained.
- Independent Linux Python 3.12.16: corrected fixture version, 21/21 passed, 1.754758867995406 s. The input jobs blob was 84fa016d68f32f6285b4723441d5640c7ce55bce (SHA256 3f8287b0f8aa8fcd4185b578bf25261c1f64f3f4ecf9f331d64d2b2953986354), legacy blob 439cf322d219e33703275d05768b87959d0d5968 (SHA256 11a9ee285231c15b150bca5081ac028bc37021a755df93c54e8d4e71fd805393), and harness fb3dc6adb5309b51c29ad1aed854dce4feb10bd2. Full result includes each production-constant SHA256.
- Existing rustfmt 1.9.0 / Rust 1.95.0 on Mac parsed and formatted the four changed Rust files with repository hard_tabs=true and edition=2021. No new tool was installed. Final test files were rechecked with empty formatting diff. This is parsing/formatting, not a Rust build.
- Independent source review checked the final formatted production code, exact digest binding, fallback behavior, and the Rust test bridge. All seven Python production constants are byte-identical before/after formatting.

The corrected harness uses a valid state/jobs/job-shaped directory symlink, and permits an existing bound owner to be legitimately cancelled after START wins. The preliminary Linux record had a normalized trailing LF and is retained as preliminary evidence; it is not used as the final source-byte qualification.

## Gate integration

The new sibling Rust tests exercise bounded ACK validation, no same-key replay, the exact SHA256 request binding across ten effect fields, private error redaction, remote exit/JSON/IO/typed-timeout categories, and run protocol_races.py against the current src/mcp/runtime/jobs.rs. The legacy reference is shipped locally, checked by SHA256, and used only in tests. No test fetches source from a network or supplies an alternative production executor.

Full Rust build/check/clippy/nextest/release gates in both feature configurations are pending an actual run of the existing ci.yml workflow_dispatch. The workflow is unchanged. The current local executor has no cargo and insufficient space; the existing Mac toolchain is used only for formatting. The repository AGENTS dev-server requirement remains a separate requirement if its maintainer does not accept the existing CI equivalent.

## What is not certified

- Python race fixtures use a fixed synthetic 64-digit digest. Exact argv/env/cwd/stdin/resource digest computation is separately source-reviewed and belongs to the Rust tests, not those Python assertions.
- Foreign-UID file rejection was source-reviewed but not dynamically exercised under another UID.
- The current deployed Mac runner differs from main; its bytes do not identify the deployed START controller source. The fence blocks the historical START implementation actually pinned and executed by this test, not every unobserved deployed version.
- No current ai395 unknown launch was closed, cancelled, replayed, or edited. The original metric job remains uncertain.
- A rejected cancellation for partial/unknown artifacts produces no prelaunch certificate. It does not prevent an earlier in-flight original operation from subsequently executing.
- Runtime-private job namespace destruction or forged receipts by a privileged external actor is outside this protocol's owned-namespace assumption.


## Follow-up: native typed completion and original producer qualification

The first owner patch (9a04df7fb1a1b6ea467ba8d8a90c5aa634a1f3fc) was dispatched
to existing CI run 47738062213, but the exact-head job remained queued in the
last pre-rate-limit observation. No Rust gate pass is claimed.

Parent source review identified that its unmarked historical JobRecord does not
prove which START helper is in flight. The pinned legacy Python race experiment
cannot qualify arbitrary deployed producers. The follow-up therefore permits
prelaunch certification only when a new original pending record persisted the
supported start_protocol and complete injected START template SHA256, verified
again before actual launch. Missing or unknown pins retain legacy bound-request
status/cancel behavior; they cannot create a fence or authorize replay.
No existing receipt is modified or upgraded.

The new native API represents prelaunch cancellation separately from real
process output, and HIA/REA consume that distinction without synthesizing exits,
logs or worker/domain reports. The real-process terminal decoder and all seven
embedded Python helper constants remain byte-identical. Added Rust tests cover
the new typed and producer-selection boundaries; their source/format review is
not a claim that Cargo executed them.

Mac existing Rust 1.95/rustfmt parsed all 16 final Rust inputs successfully in
0.500809907913208 seconds, job 1a24e8377c8-e37d-1603f, authoritative exit 0.
The core GitHub rate limit was observed at 5000/5000 with reset 2026-12-07
03:48:03 UTC. New source remained in function stores and the isolated Mac
directory until normal API availability; no credential/quota switching occurred.
The final revised head requires its own unchanged full CI run.

The original unknown jobs remain unknown: 1a24e309bf9-e37d-15aac,
1a24e2dcf95-e37d-15a86 and 1a24e612084-e37d-15e48. This scoped protocol repair
does not retroactively prove their original producer or cancel them.
