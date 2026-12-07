# Independent review of the prelaunch cancellation fence

## Review verdict

The reviewed main-source patch now has a coherent prelaunch exclusion argument, and the exact embedded production Python helpers passed an independent Linux run of all 21 declared race/invalid-state tests. One concrete liveness regression found during this review was corrected before the final run. Two test-fixture weaknesses were also corrected.

This is **source review plus executable helper qualification**, not deployment approval or a claim that the original ai395 job has been resolved. The full Rust integration gates have not been run in this review. The actually deployed controller/START source has not been identified merely by reading an older saved runner. No live original job, runtime configuration, execution policy or deployed binary was modified.

## Fixed identities

Repository: TrillionniumFoundation/hepta-runtime.

Base commit: 0d6496483b0119bc8a55ee08779ac4e4d4ec0366.

| Artifact | Git blob SHA |
|---|---|
| Base src/mcp/runtime/jobs.rs | 439cf322d219e33703275d05768b87959d0d5968 |
| Base src/mcp/runtime/ssh.rs | 74380655b7f45dae868ea094542da42953fa24cb |
| Base src/mcp/runtime/ssh_direct.rs | 610c0dfe11b3c607d4bbed05ef29b2dbf9c2b38b |
| Reviewed formatted jobs.rs | 3d75059c4b5bfd0ee35c0d0816f1ab10c136f9dd |
| Executed pre-format jobs.rs v3 | 84fa016d68f32f6285b4723441d5640c7ce55bce |
| Reviewed formatted ssh.rs | 56b19fa20a5980fb987375407975c1985fbedbe3 |
| Rust jobs admission/digest/CI-wiring tests | 09aeb0ba281b7f74f62eb925613bddd74b506bbc |
| Rust SSH classification tests | 44d29b56409200809cf9e8c687b553ca1e4fc441 |
| Executed race harness v3 | fb3dc6adb5309b51c29ad1aed854dce4feb10bd2 |
| Independent Linux final raw result | 3b2709f9657512e9fa40e0841b26924a83fc77ab |
| Original design | 2e9a5740114d11590477c527bc6a6b6a00b3b91c |
| Observed older deployed runner | 73bbd655c5ec5c9be2a0fbe62f8677301caff9c3 |
| Earlier independent Linux result, retained | 56af6ad1f405c122ba50c09091e8e0cb2d75078c |

The exact executed files were verified against their Git blob identities before execution. The later formatted jobs.rs/ssh.rs differences were independently read: only Rust formatting/trailing commas changed, and all seven production Python constants in formatted jobs.rs compare byte-for-byte equal to the executed source. No new helper execution is implied by this formatting comparison. Their ordinary SHA256 values are:

- jobs.rs v3: 3f8287b0f8aa8fcd4185b578bf25261c1f64f3f4ecf9f331d64d2b2953986354
- base jobs.rs: 11a9ee285231c15b150bca5081ac028bc37021a755df93c54e8d4e71fd805393
- harness v3: a984d3b3cb3aee7c4220ac00b9ff711f199026999832d0ec913432631ebbac79

The earlier independent run copied sources through a patch writer that added one final LF outside the embedded constants. Its raw result preserves those different whole-file hashes. The final run above uses exact original bytes and supersedes that earlier run for the final source pin; no old timing or result was silently rewritten.

## Review method

The reviewer read every change to jobs.rs and ssh.rs, then the unchanged supporting paths needed to assess the change: descriptor-anchored private directory/file readers, original and new START before staging, complete metadata-to-spawn order, the Rust full-request digest/reuse checks, status and cancellation dispatch, original-owner cancellation, and the SSH capture/decoding path. The base recursive tree was untruncated; this was targeted semantic review, not a claim to read all 5,889 entries.

Root AGENTS.md, .agents/architecture.md and .agents/tool-authoring.md were read at the base revision. There are no nested AGENTS.md files in the reviewed source subtree. The repository's Rust 1.95.0, formatting, locked feature-matrix checks/lints/nextest and release gates remain distinct from the Python helper tests.

The test harness extracts the actual Rust string constants and assembles them in the same order as the production callers. It executes complete START helpers and their real Python supervisor with harmless private marker workloads. The race barriers use sys.settrace on production line numbers rather than a substitute launch state machine. Tests use real subprocesses and flock in an independent private scratch namespace.

## Concurrency argument

The existing START obtains launch.lock before inspecting prior request/submission metadata. It retains that lock through request/input/runner staging and the systemd-run or detached Popen submission. The request and runner artifacts are durably written before submission. The detached child does not inherit this lock: the descriptor is close-on-exec and Popen uses close_fds=True.

The new cancellation path validates the original job/directory/unit/full-digest query. If a safe request.json already exists, it returns to the original bound observation/cancellation path. If no request exists, it acquires the same launch.lock and checks again.

| Order | Evidence under the lock | Consequence |
|---|---|---|
| Cancellation wins before staging | Only the validated lock exists | Create owner-intent.json exclusively, bind original identity and nonce, fsync file and directory, return cancelled_before_launch |
| Old START arrives after the fence | Reserved owner-intent.json exists without request.json | The audited legacy START refuses before staging/spawn, even though it cannot parse the new schema |
| New START arrives after the fence | Valid exact-bound fence exists | Return the same cancelled-before-launch terminal; do not stage or spawn |
| START wins and stages a request | request.json exists | No prelaunch certificate; use the existing owner-bound observation/cancellation mechanism |
| Partial/torn/conflicting state exists | Unsafe file, bad binding, unknown entry or partial submission artifact | Refuse certification and preserve uncertainty; do not repair or replay |

Using owner-intent.json matters. It is already a reserved tombstone in the audited older START; inventing an unrelated new marker filename would not necessarily stop an old helper already in flight.

A lost acknowledgement does not require re-execution. A complete fence can be reread under the same lock and its file/directory durability barrier completed before returning the same nonce-bound terminal. Torn or malformed content is rejected rather than rewritten. No synthetic child PID or exit.json is produced. When conflicting or partial state instead yields cancel_unknown/refusal, cancellation has not certified prevention: an already in-flight original operation may still execute. Refusing replay and confirming cancellation are different outcomes.

This proof assumes the existing runtime-owned private namespace is not maliciously deleted and recreated outside this protocol. A prior observed directory absence alone does not prove historical non-execution. The durable reserved-slot fence constrains future conforming delayed launchers; it cannot retroactively reconstruct effects after out-of-band metadata destruction.

## Identity and authority checks

The Rust RequestBinding includes executable, ordered arguments, host, cwd, environment values, stdin, timeout, nice level and CPU/memory limits. Its full SHA256 is retained for idempotency comparison. The old 64-bit prefix is not accepted as authorization to relaunch. An uncertain operator record still has no retry-launch path.

check_ref/check_binding preserve the original configured host target, remote job directory and execution-mode binding. The remote fence carries job_id, job_dir, unit and the full request digest; the v3 Rust terminal predicate requires those exact values, lowercase full-length digest/nonce, the schema/result/state/outcome, authoritative terminal flags, workload_submitted=false and automatic_retry=false.

The Python harness deliberately supplies a fixed valid digest. It tests remote digest equality/rejection and cannot establish that Rust's digest calculation included every argument. That separate Rust calculation and reuse path were source-audited; their executable integration tests must be reported separately.

Existing owner cancellation remains on the established path. It validates the frozen owner identity and UID before signaling, uses pidfd on Linux where available, and retains the explicitly non-atomic macOS account scope. A request-only directory or an observed owner is never reclassified as pristine non-submission. This patch does not grant execution approval, change host policy or create a new-key retry.

## Filesystem checks

The reused directory helper walks with descriptor anchoring and no-follow flags. Private state/jobs/job directories must have the expected effective UID and mode 0700. Job files reject symlinks, nonregular objects, hard links, foreign ownership, group/other write permissions, oversized JSON and changes during a read. The new lock additionally requires one regular inode, exact mode 0600 and a matching observed inode; the new fence uses O_EXCL/O_NOFOLLOW and file plus directory fsync.

The final executable suite tests a correctly shaped directory-symlink path, fence symlinks, hardlinks, FIFO, unsafe write permissions, a symlinked launch lock, torn JSON, partial artifacts and unknown directory entries. Outside fixture targets remain unchanged.

A separately provisioned foreign-UID fixture was not executed. Foreign ownership rejection is supported by the explicit source checks, not by pretending the 21 tests cover a different operating-system user. Likewise, the tests do not claim to withstand arbitrary out-of-band privileged namespace destruction.

## Findings and repairs from this review

### Resolved: known-owner observation could block behind an in-flight START

The first patch unconditionally acquired launch.lock before checking request.json. If START had already published a request and stalled in systemd-run or before publishing launch.json, this would newly block status/cancellation that previously could inspect the existing owner.

The v2/v3 patch safely reads request.json first and immediately returns to the existing BOUND path when it exists. Only an absent request enters the launch lock, with a second check under that lock. The final race test holds the old START immediately before launch.json publication after an actual child ran; bound cancellation completes without waiting for that held launch lock. The absence race still waits.

### Resolved: directory-symlink fixture originally failed an earlier shape check

The original alias fixture used a parent named alias rather than jobs, so it was rejected by the path-shape guard before testing descriptor traversal. The v3 fixture uses alias-state/jobs/job_id with the jobs component symlinked. Its shape is legal and no-follow traversal is the relevant refusal.

### Resolved: a valid existing-owner cancellation must not be scored as a failed race test

The first before-request START-wins fixture required a successful marker workload after releasing the barrier. A cancellation that legitimately observed the newly created owner could stop the workload before that marker, without violating the prelaunch invariant. The v3 assertion instead requires durable request/submission and no prelaunch certificate, while allowing a real cancelled owner terminal. The final observed run had a successful marker; the corrected assertion also admits the valid cancellation interleaving.

### Remaining scope boundary: the deployed runner is not the deployed START controller

The saved older runner's SHA256 is 65564ce756f3a341def2cf34b2c0d54ef3e75960923c6002c4c56db13564ebf1. Its code contains supervisor intent checks, but it differs from current main, including cwd-policy behavior. A runner file does not identify the exact controller's START helper source that originally submitted it. Compatibility is proved against the explicitly pinned legacy main source, not against an unobserved deployed controller binary.

## Independent execution result

The final Linux run used Python 3.12.16 and completed in 1.754758867995406 seconds. All 21 tests passed. The raw receipt contains individual outcomes, actual fence nonces, source hashes and seven production-constant hashes.

Coverage includes cancel winning against delayed old/new START, START winning before request publication and after actual child submission, duplicate cancel/status recovering the same fence, wrong bindings, process death after durable fence publication but before acknowledgement, invalid/partial state, unsafe file types, absent-directory status and request-without-owner refusal.

The first Mac result, supplied by the implementer, is separate evidence and not counted as this reviewer's independent run. Neither run is a distributed training experiment, and neither contacts or retries the original unknown metric job.

## Diagnostics and remaining gates

The SSH change preserves bounded typed failure metadata for preparation, capture, nonzero exit, JSON decoding and untrusted acknowledgement. It avoids putting stdout, stderr, stdin or environment values into the retained launch failure metadata. These categories explain what the current caller observed; they do not prove that a remote workload was never submitted.

Some transport paths wrap cancellation/deadline states in generic anyhow errors rather than retaining an Elapsed value; those remain classified as capture_error_unclassified, rather than being mislabeled as network unavailability. The patch must not be described as having identified the historical ai395 failure phase.

The two new sibling Rust test files were fully source-reviewed. Their eight test functions cover the terminal receipt predicate, no replay after cancellation, invalid/short/uppercase bindings, changes to all ten effect-bearing request fields, bounded diagnostic retention, remote-exit/JSON classification, IO errors and a typed Tokio deadline. The HostConfig fixture was checked against the pinned config source. A new Unix test also calls the frozen Python race harness against the current commit's actual jobs.rs and an offline archived legacy_jobs.rs, verifies the archive SHA256, requires a successful child and all 21 cases, and is wired into the native test module. That wiring avoids treating a Rust-only compile as execution of the Python races. These are test-source checks, not an assertion that nextest has already run.

The implementer supplied Rust-1.95-formatted final files; the reviewer checked the resulting changes and helper equivalence. Full repository Rust compile/format/clippy/nextest and release gates have not been executed by this reviewer. Actual configured dev-server/CI validation remains a separate qualification. The exact deployed controller/START version, an authorized deployment of the reviewed code, and any subsequent handling of the original unknown job remain open. No safety-policy or authentication changes are part of this review.

