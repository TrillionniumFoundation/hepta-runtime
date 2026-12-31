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

## Current integrated source

The integrated coordinator combines explicit version 2 storage profiles with
complete transaction-plan binding for qualify, activate, verify and rollback.
A missing or changed saved plan refuses reconciliation before lifecycle locks
or a native write request. The SQLite initialization and connection-lifetime
repair remains in the public provider.

Current scoped_deployment.py: 38979 bytes,
SHA256 1b8e6cb871fa539832028afffabc0afb8151ed0b5f8a2df2413a7fa1a9496d38.

Current test_scoped_deployment.py: 27308 bytes,
SHA256 d6e8594411f692aa8f45901745eb3a181f0eaff67762a848f664fdcb6ffe2728.

The complete scoped suite retains the 49 original methods, the 20 explicit
storage-profile methods and the four transaction-plan binding methods. Its
73 methods join 94 ordinary Colab methods for 167 natural tests. Qualification
must bind the actual integrated source; the historical results below retain
their original source identities and do not qualify these integrated bytes.

## Historical home-profile qualification

The home-profile coordinator recorded by commit b882c2c2a5c0c2705dfae0cd4608bb994ecf4442 is 38,726 bytes, SHA256
5abb80160d62f6bc490e8f1e4f9133bf8227e24e20aebcf016dcc847ba0b8c0a.
The test source is 25,086 bytes, SHA256
37de58063aec4f579f9de5d4d6d4da6c78f3c2f5d06e42cc47aa6a6116c38a32.

All 69 cases passed once in a local Linux unprivileged user namespace, using
these exact sources. The kernel mapped the invoking unprivileged UID to UID 0
inside that fixture; root-directory ownership was checked normally, without
changing or mocking the production check. The run used one CPU, nice 15,
CPU limits 10/12 seconds, 256 MiB address space, a 4 MiB file bound, 64 open
files, no core dumps, and a 30-second alarm. Measured wall time including
module loading was 0.185201916 seconds; the unittest runner reported 0.056
seconds. There were no failures, errors or skips. The earlier 12-case local
parser subset and its separate 0.017824583-second cost remain recorded.

The private test home was created only for that run and its four empty
directories were removed afterward. Descriptor walks, permission checks,
xattrs, hard-link/symlink refusal, exclusive creation and flock competition
used actual local files and kernel behavior. Commit and lifecycle scenarios
are fixtures; the eight isolated-home filesystem cases substitute only pwd's
home identity. The namespace qualification does not verify the real target
host, deployed sources, account state, native H delivery or Colab readiness.
It performed zero provider calls, zero science executions and zero native
shim CAS operations. Publication does not install or activate the release.

### Retained baseline evidence

The earlier source 243bb6ce6b77856e88d4740d4ad3a6ad704622f2406a7f266073bfb8eb2b9588
and test source 5bdc531349391c0387d432e3e80d31e3afab5978f0266ecef3e06742fb2eb97e
passed 49 cases on ROG. That result remains evidence for the earlier version,
not a substitute for target-host admission of this revision. The un-namespaced
executor root is owned by an unprivileged UID and was correctly refused by
the root-owner gate. No ownership guard was weakened to obtain either result.

Separate qualification inputs remain the original 18 closures/280 Python
files, all pinned normal router files, the full 34-file candidate, 37 scoped
routing cases against the captured registry, 17 provider/helper cases, seven
runner metadata cases, and 12 installed-SDK denied-network cases. They do not
demonstrate a live successful scientific run.

## Frozen private plan

The new explicit storage schema is hepta.colab.scoped-deployment.v2. The caller pins
the entire plan by SHA256. It includes:

- Actual configured host, UID, hostname and effective home.
- An explicit storage_profile: private-tmp-v1 permits one private owned immediate task directory under /tmp; private-home-v1 permits only the effective home plus .local/state/hepta-scoped-deployments/<request_id>. The home namespace and task directory must both be owned by the effective user with exact mode 0700. The task name must equal the request ID.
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

## Home storage profile revision

The earlier 49-case result describes the retained version 1 baseline. The following historical home-profile result is limited to an explicit storage schema and path admission: source scoped_deployment.py is 38,726 bytes, SHA256 5abb80160d62f6bc490e8f1e4f9133bf8227e24e20aebcf016dcc847ba0b8c0a; test_scoped_deployment.py is 25,086 bytes, SHA256 37de58063aec4f579f9de5d4d6d4da6c78f3c2f5d06e42cc47aa6a6116c38a32. The complete 69-case local namespace result is recorded in SCOPED_DEPLOYMENT_TEST_RESULT.json, with its environment and limits. Actual target-host admission remains separate.

The two allowed storage profiles are explicit and cannot be used to relabel each other. Every path is canonical, every ancestor is walked through an O_NOFOLLOW directory descriptor, and the original root-owner and writable-ancestor restrictions remain. The sole sticky-directory exception remains root-owned /tmp. A home plan is read only beneath the exact effective-user namespace; its task root then must agree with the hashed plan and request ID. Version 1 plans are preserved as historical inputs and are not silently migrated by this revision.

Only scientific input manifest paths change when selecting a different storage profile. Scientific source, protocol, input bytes, account, request, provision key, resource profile, protected requests, retained closures, lifecycle locks and native active-shim CAS retain their existing checks. Storage relocation is not an authorization to retire or replay prior UNKNOWN work.

The reviewed native binary writer creates its lock and .hepta-write temporary file descriptor-relative to the target parent and publishes in that directory. Its exception wrapper prints exception type and message without a traceback; a bare Errno 122 receipt therefore cannot identify an exact failed syscall. A mount with usrquota and global statvfs free space does not itself report the user's quota. A successful native write and full source/hash verification in the new location are required before relying on it for deployment. The reviewed repository source identity must not be represented as an independently verified deployed helper build.

For qualification on the home filesystem, set HEPTA_DEPLOYMENT_TEST_STORAGE=private-home-v1 only in the bounded test process. The test fixture expects the authorized private namespace to exist and does not relax the production guards. The 20 added cases cover explicit schema/profile binding, exact namespace and request-root binding, and real directory/file permission, symlink and hardlink behavior. The isolated home filesystem fixture substitutes only pwd's home mapping; commit and lifecycle scenarios remain fixtures. This is zero provider execution, zero science execution, and zero native shim CAS.
