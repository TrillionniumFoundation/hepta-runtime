# Scoped release deployment contract

## Scope

The old release map remains byte-identical with 16 scientific releases. One
separate, tightly scoped sidecar adds the reviewed CPU600 runner: the effective
total is 17 scientific closures and 19 source closures including retained
control and observation. Account configuration, old runner sources, normal
hepta-compute, old closure pins and historical request identity remain intact.

The coordinator never submits science, uses credentials, retires UNKNOWN
work, or writes the active shim. The sole activation operation is native H
binary_write with the fresh expected_version and exact postimage emitted in
the private READY_TO_COMMIT receipt.

This is single-file atomic CAS with cooperating lifecycle locks and repeated
source/identity gates. It is not a filesystem-wide atomic transaction against
arbitrary concurrent same-UID/root writers.

## Current transaction-plan binding

The current coordinator requires the saved complete transaction plan binding
for verify and rollback, as it already did for qualify and activate. A missing
or changed binding refuses reconciliation before acquiring lifecycle locks or
emitting a native write request. Existing account/request locks, retained-job
routing and UNKNOWN-delivery rules are unchanged.

Current scoped_deployment.py: 36,863 bytes,
SHA256 a56163ab77cad6ff4f5929b9356644c68be56730f580ab7ac8b416ceb6559cbd.

Current test_scoped_deployment.py: 21,135 bytes,
SHA256 35c6edd04105452aaa6a4b45908acf57429bfef6879c1abe21e4a7075fcd5c6c.

The 53 natural methods preserve all 49 original assertions and add missing and
changed transaction-plan cases independently for verify and rollback. Their
complete discovery with the 91 existing Colab methods is 144. Actual execution
must be established by CI evidence bound to this source revision. The original
49-method result below and SCOPED_DEPLOYMENT_TEST_RESULT.json retain their exact
historical source pins; they do not qualify this revision or activate Colab.

## Historical qualified source

scoped_deployment.py: 36,610 bytes,
SHA256 243bb6ce6b77856e88d4740d4ad3a6ad704622f2406a7f266073bfb8eb2b9588.

test_scoped_deployment.py: 18,913 bytes,
SHA256 5bdc531349391c0387d432e3e80d31e3afab5978f0266ecef3e06742fb2eb97e.

All 49 tests passed on ROG. File descriptor walks, ownership/modes, xattrs,
hard-link/symlink refusal, exclusive file creation, and flock competition
used actual local files/kernel locks. Native commit and lifecycle scenarios
were controlled fixtures. The run made zero provider/science/native-CAS calls.
It did not activate a version or establish live Colab readiness.

The executor container has a non-root-owned root directory. Its filesystem
tests were refused by the strict root-directory check; that failure is retained.
The check was not relaxed. The full suite then passed on the actual host.

Separate qualification inputs are the original 18 closures/280 Python files,
all pinned normal router files, the full 34-file candidate, 37 scoped routing
cases against the real captured registry, 17 provider/helper cases, seven
runner metadata cases, and 12 actual installed-SDK denied-network cases.
The SDK qualification does not demonstrate a live successful scientific run.

## Frozen private plan

The exact closed schema is hepta.colab.scoped-deployment.v1. The caller pins
the entire plan by SHA256. It includes:

- Actual configured host, UID, hostname and effective home.
- A private owned immediate task directory under /tmp.
- New account, request ID, its normal hc- provision key, artifact names and
  unchanged private-ml-cpu600-as16g-art96m-v1 resource profile.
- A substantive new scientific source, protocol, private input manifest and
  every declared input, each with absolute path, full byte count and SHA256.
- Protected old request/job/source/runner identities and expected routes.
- The full candidate manifest/source directory and new dispatcher source.
- Old shim source, active old dispatcher, accounts, release-map, compute shim,
  router runtime manifest and bootstrap pins, and this coordinator's own SHA.

The normal provision key is hc- plus the first 40 hexadecimal characters of
SHA256(request_id UTF-8). The private manifest owning_task must equal request_id.
Old requests/keys and old scientific source hashes cannot be reused.

The new request must be absent from both the router plan ledger and provider
job ledger. Freeze first, activate the release, then normal plan/execute.
A fixture key is not an approved activation input; scientific scope is reviewed
by the task owner before the concrete private plan is supplied.

The actual host's UID/home/hostname are checked independently. The configured
H host alias is bound by the caller's tool request. Descriptor walks reject
symlinks, writable ancestors and unsafe ownership. Only root-owned sticky
/tmp above the private task root is allowed as a shared writable ancestor.
Regular single-link file checks and bounded xattr checks remain enabled.

## Qualified deployment sequence

Run with the verified host interpreter and -I -S -B:

    python -I -S -B scoped_deployment.py --plan PLAN \
      --plan-sha256 PLAN_SHA --mode qualify

This creates only task-owned audit files/locks and verifies the actual frozen
scientific inputs, old closures, normal router and candidate sources. It does
not install a source directory or emit an activation CAS.

Then, using the same exact plan:

    python -I -S -B scoped_deployment.py --plan PLAN \
      --plan-sha256 PLAN_SHA --mode activate --wait-seconds 180

The coordinator holds its task deployment flock, then the existing normal
hepta-compute request lock and account lock in their original order. It does
not borrow a production training/memory lease.

It verifies all 18 retained closures and router pins, protected historical
routes, host/account/request scope, complete candidate source, and exact new
scientific source/protocol/input identity. It verifies the new key is absent.

It creates new versioned code directories only: files 0400, complete
directories 0500. An existing incomplete or changed stage is refused, never
silently repaired. The sidecar is create-only or must match exactly. The old
main registry is not changed. New routing is checked without executing it.
All retained/source/input gates are repeated before READY_TO_COMMIT.

The ready receipt contains the fresh native expected_version, preimage and
postimage SHA256, exact postimage base64, and monotonic deadline. Only the shim
entry path and dispatcher hash differ from its pinned old bytes.

While the coordinator is still running and before its deadline, invoke native
H binary_write using the exact receipt's native_binary_write object. Preserve
the native tool's original return receipt. Never replace this with a shell
overwrite, inode patch or reconstructed version. A ready file alone does not
prove that the coordinator is still holding its locks.

The coordinator observes the actual new shim, verifies preserved ownership,
mode and xattrs, repeats source/input/identity gates and only then reports
ACTIVE_VERIFIED. Retain both native write and observed-state receipts. Use a
durable H process bound long enough for preflight plus its 180-second window.

## Unknown native delivery

If native delivery times out, do not resend or reverse automatically. A delayed
write may arrive after the coordinator's deadline. Timeout is therefore
COMMIT_NOT_OBSERVED_RECONCILIATION_REQUIRED with UNKNOWN delivery, never proof
of no activation. All staged sources/routing remain.

An existing ready receipt blocks a second activate request. Reconcile via:

    python -I -S -B scoped_deployment.py --plan PLAN \
      --plan-sha256 PLAN_SHA --mode verify

This reacquires normal locks and verifies current source and routing state.
An old current pointer is PREIMAGE_CURRENTLY_OBSERVED, not a historical proof
that no activation happened. Changed content/version/metadata or source fails
closed. No scientific operation may be inferred or replayed from these checks.

## Rollback

    python -I -S -B scoped_deployment.py --plan PLAN \
      --plan-sha256 PLAN_SHA --mode rollback --wait-seconds 180

Rollback can emit a native CAS for the saved old shim only while the exact new
shim is active and the validated scoped-account ledger contains zero rows for
the new runner. Any row, including a terminal job, produces
RETAIN_NEW_RUNNER_ROUTING and no write request. Ledger validation and normal
locks remain mandatory.

Once a new job exists, retain the new source and sidecar so normal status,
read, fetch and collect can resolve that runner. Do not remove the sidecar,
restore an old dispatcher, overwrite installed v24, or retire UNKNOWN work
to force rollback. A later migration needs its own reviewed contract.

A verified pre-job rollback retains the staged source and sidecar for audit;
the original dispatcher ignores the sidecar. Partial stage failure never
authorizes changing the active shim. Uncertain native delivery requires
verification, not a guessed rollback.

## Normal scientific chain after activation

    hepta-compute plan --provider colab --account ACCOUNT --accelerator cpu \
      --timeout 600 --request-id REQUEST --source SOURCE \
      --private-input-manifest MANIFEST \
      --colab-resource-profile private-ml-cpu600-as16g-art96m-v1 \
      --colab-private-inputs-cpu600-v1 --artifact RESULT.json

Use normal execute, inspect and collect with exactly the same request. Retain
failures, costs, input attestations, artifact hashes and release receipts.
Exit zero is not sufficient proof of a successful scientific result.

The unchanged profile is wall 600, CPU soft/hard 550/560 seconds, AS 16 GiB,
one CPU affinity, nice 15, FSIZE 4 MiB/file, NOFILE 64, CORE 0. AS is not a
cgroup or aggregate RSS guarantee. Inputs remain at most 16 files, 4 MiB each,
8 MiB total and 9 MiB archive. Artifacts total 96 MiB but each file still
respects FSIZE. The release does not install NumPy or establish its version;
the frozen scientific program must check its actual required dependencies.

## Publication boundary

Public candidates: scoped_deployment.py, test_scoped_deployment.py,
scoped_release_dispatcher.py, and this contract. Their account/request names
are synthetic or plan inputs. Source hashes are source identities.

Private: real plans, account/registry files, request/job/runtime identifiers,
inputs/manifests, raw operational receipts, and the installed historical
private source snapshot. Keep those in the private artifact store. Do not
replace the complete CPU600 extension with the smaller maintained public
runner. No original UNKNOWN scientific result is closed by this deployment.
