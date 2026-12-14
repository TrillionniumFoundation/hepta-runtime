# Prepared WSP32 single-attempt host launcher

This is source preparation. The scientific protocol remains
c543b3ae8c9662d909f975e430c00f3c4eb69f75fb6a85e67d3e8d7b167c9fe8.
No actual WSP32 scientific process has started. The root must publish and
review the final v2 source bundle before invoking this launcher.

## Binding and execution

The dispatcher must verify host_launcher.py against HOST_LAUNCH_PLAN.json and
the final published commit. The launcher requires the full publication commit
as an argument and records it as the dispatch binding; it does not contact
GitHub or pretend to verify Git membership. Actual source bytes are checked
independently by their hashes.

Before it starts any scientific child, the launcher pins the final protocol,
all eight scientific sources, the existing ten-case host receipt, source seal
and independent review. It then checks the original standalone Python binary,
mother and unchanged WSP26 candidate gzip files, original HIA image/build/
qualification, original kernel/integration protocols, full WSP30 archive, and
both original runtime-profile files. The profile files must also be identical
to their members in the bound archive.

The existing WSP30 receipt fixes CPU 0. The child uses the original WSP30
transport's Python/deps/research tree, CPU affinity and three thread variables
set to 1. PYTHONHOME is removed and PYTHONPATH points at the existing deps
directory. No installation, environment search, rebuild or profile replacement
is attempted. The existing eight-source scientific runner still checks the
live profile before and after its actual row/model work; the outer launcher
does not add another model, row or profile execution.

## Single claim and retained failure

The following fixed, create-only directory is the attempt claim:

    /home/qian-qi/qvi_readout_20261214_5177_v1/native_recovery/wsp32_c543b3ae_science_attempt_v1

It is created before the input preflight. Even a preflight failure retains the
claim. There is no alternative work-directory argument and no retry path.
The only operator execution key is specified in HOST_LAUNCH_PLAN.json. An
uncertain operator launch must be reconciled under that same identity.

The child has a 600-second deadline. Only that owned child is stopped if it
times out or the wait is interrupted. The launcher does not rerun it. A 900-
second outer operator limit gives failure collection time. All scientific
budgets remain exactly 1500 Q rows, 1284 n=0 terminal rows, at most 2784 native
calls, 1004 original predicts and 1004 independent single-layer hidden audits.

The output retains the claim, original launch decision, child stdout/stderr,
partial public/private results, a transport receipt and a private ZIP. If an
interruption prevents a trustworthy progress report, exact counts remain
unknown; they are never replaced with zero. Unexpected or unreadable outputs
cause a collection failure and remain in the attempt directory. A ZIP created
after collection failure is explicitly incomplete. Rejection, preflight
failure or interruption produces a nonzero launcher exit status.

No checkpoint is rewritten, no candidate is generated, and nothing is adopted
into production. The original WSP28 failure and old frozen identities remain.

## Preparation evidence

HOST_LAUNCHER_SYNTAX.json records one stdlib ast.parse-only job over this
launcher source. It did not import or execute the launcher, load a checkpoint,
call a model/native image/solver, create the scientific attempt claim, or
repeat any qualification. INPUT_IDENTITY_PREPARATION.json records read-only
raw-file fingerprints of eight existing inputs. Fingerprinting the two gzip
checkpoints did not deserialize their model contents.

The previously completed host qualification count remains 20 tiny checks
across the preserved unexecuted v1 and corrected v2 preparations. This launcher
adds no qualification or scientific attempt. The original unknown WSP32
source-directory preparation job is not reused, relaunched or reinterpreted.
