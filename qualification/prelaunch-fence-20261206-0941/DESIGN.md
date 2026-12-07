# Original-job launch uncertainty: bounded diagnosis and cancellation fence

Status: research patch design; **not deployed**, no existing job receipts altered, no execution key replayed.
Base: TrillionniumFoundation/hepta-runtime @ 0d6496483b0119bc8a55ee08779ac4e4d4ec0366.
Observed deployed Mac runner SHA256: 65564ce756f3a341def2cf34b2c0d54ef3e75960923c6002c4c56db13564ebf1.
The deployed runner differs from main (including main's newer allowed_cwd_prefixes handling); source analysis therefore does not identify the exact deployed binary.

## Observed blocker

The ai395 metric job 1a24e309bf9-e37d-15aac and independent metadata probe 1a24e2dcf95-e37d-15a86 returned launch_unknown. Exact retry of the metric request reused the original identity with retried_launch=false; status could not open the original remote job directory. Cancellation remained cancel_unknown / termination_confirmed=false. A separate later authenticated health probe succeeded. These observations do not prove either remote launch or non-launch, and healthy later SSH does not identify the earlier failure phase.

In jobs.rs, preserve_launch_outcome currently maps both malformed acknowledgements and every transport error to the same generic launch_unknown reason. The original phase/cause is lost from the durable receipt. BOUND_OBSERVATION_CODE opens an existing directory/request before CANCEL_CODE; consequently a late original launcher cannot be atomically fenced through the existing cancellation API if its directory does not yet exist. Existing operator requests correctly never replay uncertain records.

## Minimum change

1. Add bounded typed failure metadata at the Python JSON transport boundary: request preparation, SSH capture, child exit, JSON decode, and acknowledgement validation. Preserve structured error kinds / exit codes when known; retain uncertainty and automatic_retry=false. Do not echo stdin, environment values, unbounded stdout/stderr, or infer non-submission from textual errors.
2. Add a prelaunch cancellation protocol inside the existing jobs owner. Keep existing native policy, host binding, full request digest, audit intent and same-key rules. Do not add an alternate executor.
3. Cancellation may create/open only the existing original job directory via the existing descriptor-anchored private-directory function. It takes the **same launch.lock** that START holds before staging request/input/runner.
4. A pristine directory containing only the validated lock may receive a one-time O_EXCL, mode 0600, full-bound cancellation fence. Any existing request, staging artifact, malformed fence, unknown entry, unsafe inode, symlink, or binding mismatch prevents prelaunch certification.
5. Store the new schema-tagged fence in **owner-intent.json**, a reserved filename that existing pre-patch START already rejects when request.json is absent. A separate new filename would not block an already in-flight old START. The fence is not a synthetic owner PID or exit receipt; it identifies the cancellation protocol explicitly.
6. File contents and directory entry must be fsynced before a terminal acknowledgement. All readers of the fence hold the launch lock. A valid complete fence left before acknowledgement can be re-observed and its durability barrier completed; torn/unsafe content remains unknown and is never repaired.
7. New START checks the fence before staging anything and returns cancelled_before_launch with original binding. An in-flight old START hits its existing reserved-artifact guard and refuses launch. An already staged START wins the lock: cancellation then follows the existing frozen-owner cancellation path, and never claims not-started.
8. Status/await recognize the explicit cancelled-before-launch terminal state without fabricating exit.json or a child exit code. Same-key calls remain bound to the original job and never execute again. READ remains a log read, not proof of a launch.
9. Preserve the system_jobctl/isolated route unchanged. The protocol is specifically the existing operator helper path.

## Required race and failure tests

The test harness extracts the exact Python constants from patched jobs.rs and invokes real local Python subprocesses against private temporary directories. It executes actual START preflight paths; any workload is a harmless private marker.
- Cancel before delayed new launcher, and before delayed legacy launcher: marker absent.
- START acquires lock / stages binding first: cancel cannot certify non-launch.
- Same cancel and subsequent status return the same nonce-bound terminal fence.
- Wrong digest, job ID, unit, or path: reject without changing existing fence.
- Process death after fence publication but before acknowledgement: status recovers the same durable record.
- Incomplete fence and partial submission artifacts: no terminal success and no replay.
- Symlink, hardlink, FIFO, unsafe mode, substituted directory: fail closed without touching targets.
- Invalid ACK vs transport/decode failures remain separately classified, without returning private error contents.
- No new-key retry, legacy 64-bit-only authority, or fake exit record is introduced.

The scope assumes the existing runtime-owned private job namespace has not been maliciously deleted/recreated by an out-of-band privileged actor. A single absent-directory observation is not proof. The lock plus durable reserved-slot fence is what makes any delayed conforming launcher unable to submit; metadata destruction outside this owner remains out of scope and must not be silently treated as historical non-execution.

## Validation and persistence

Read AGENTS.md, architecture.md and tool-authoring.md at the base pin. Repository full Rust gates require Rust 1.95.0, cargo-nextest 0.9.137 and the configured dev server. The current local environment has Python 3.12.16 but no cargo in PATH and repeatedly reconnects; run the executable Python protocol races where available and report actual Rust gates as pending unless run. Keep exact source/result receipts in immutable Git blobs before scratch can reset. No production deployment or original unknown-job state mutation is authorized by this research patch.
