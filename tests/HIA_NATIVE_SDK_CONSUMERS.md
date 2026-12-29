# Private generation and consumer trial

Run with the [same SDK fixture and isolated inputs](HIA_NATIVE_SDK.md).
This script uses four SDK objects sequentially over one new temporary
store. It performs three clean reopens in one process. It does not
connect to a running service or test recovery from a process crash.

```bash
set -eu
umask 077
mkdir -m 700 "$TRIAL"
env -i PATH=/usr/bin:/bin HOME="$TRIAL" TMPDIR="$TRIAL" \
  LANG=C.UTF-8 LC_ALL=C.UTF-8 "$PYTHON" -IB tests/check_hia_native_sdk_consumers.py \
  "$ROOT" "$COLD/service/direct" "$COLD/control/native/flat"
```

The experiment uses an explicit artifact-size policy on fixed development
fixtures. It initializes an empty slot, restores the baseline and retains
a baseline lease A. It then replaces the active generation and acquires a
rewrite lease B. Calls on both leases must observe the matching retained
digest, generation and wrapping-add result.

After a real rollback and clean reopen, new callers must acquire the
baseline. Previously acquired leases still pin their respective images.
Both are released, the store is reopened, and each released handle must
be rejected with E_HIA_LEASE. No persistent lease identifiers appear in
the report.

The first eight paired blocks run with B selected. Another eight run
after A is restored. Each block alternates ABBA or BAAB and uses the
same input within the block. The script reports 32 measured uses per
image and one additional invocation by the fresh post-rollback consumer.
The intervals cover the SDK consumer method and disposable native
processes, including startup overhead. They are distinct from a bare
ctypes timing.

Subtracting both sets of measured intervals from the total trial wall
time gives all other experiment time, including qualification, private
state changes, reopens, the extra invocation and cleanup. The comparison
charges that remaining time once. It is a conservative single-trial
accounting convention. It cannot estimate a deployment-wide return or
authorize a public net-benefit claim.
