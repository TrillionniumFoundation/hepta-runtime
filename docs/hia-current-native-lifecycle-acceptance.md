# Published native job lifecycle acceptance

This is a separate successor consumer of the complete current-native installed
acceptance profile. It requires a real successful report from
`tests/hia_current_native_acceptance.py`, its explicit complete SHA256, the same
exact Runtime and Hepta commits, and the original physical installation. A
report from another source, an incomplete public default/false build pair, or
an unreconciled original job is refused before the lifecycle campaign.

The driver is `tests/hia_current_native_lifecycle.py`. Its implementation and
refusal controls are not an actual native acceptance result. A qualification
requires a new execution report with `status: PASS`, complete original
component reports, actual public wire captures and native terminal witnesses.
The current parent consumer and this successor must execute from the same
frozen Runtime commit. No result from the historical F/D profile, the old
fourteen-route endpoint, or a prior Hepta frontend is inherited.

## Three distinct outcomes

| Case | Actual operation | Required evidence |
| --- | --- | --- |
| Public RPC cancellation after publication | Call the real public `hia_artifact` with an owned path, wait for a real published native Worker to block on that path, then cancel a pending same-key observation through MCP `notifications/cancelled`. | Exact RPC `-32800`, unchanged complete controller job inventory, the original Worker still alive, no durable cancel receipt, and successful original artifact completion after releasing the input. |
| Installed native durable cancellation | While another real public artifact job is blocked at its owned input, invoke the installation's original `hia-job-cancel` with its actual authority and receipt-writer images. | Atomic identity-bound signal acknowledgement, original cancellation receipt, subsequent native status, complete terminal publication and matching witness for the original nonce, and the original Worker child confirmed terminal. |
| Public crash and restart recovery | Kill only the private MCP process owned by this test through its pidfd, start the same installed service against the same private controller state, and repeat the exact original public request key and body. | Observed `SIGKILL` exit, original Worker remains alive, restart returns the same operation/job/request identity, no additional job publication, successful original artifact bytes after release, and identical completed replay without a new durable job. |

An MCP cancellation response alone never proves durable job termination. The
second case is an installed native role component exercise on a real public
job; it does not qualify a public durable-job cancellation route. This profile
requires exactly the existing eleven HIA tools and three metadata routes. A
future versioned public status/cancel extension needs its own catalog and
authorization contract and separate actual execution.

## Actual kernel boundary

The fixture is a new private regular file under an artifact root already
authorized by the real installer. No installed profile, role, manifest,
catalog, source, or image is edited. The only configuration change is a new
private controller `state_dir`; all installed Worker and host authority
remains unchanged.

An owned Linux write lease blocks the real Worker's read open. A kernel SIGIO
lease-break notification is required. The receipt also captures the actual
lease owner/device/inode row from `/proc/locks`, the published original
request and owner, and the Worker's `/proc` start identity and pidfd. A sleep,
synthetic `accepted` response, substituted executable, or manufactured job
receipt cannot satisfy the boundary. The original five-second kernel-barrier
wait is retained. A lease that expires before the required observation fails
the case.

During a break caused by a read open, Linux may report the pending read-lease
type through `F_GETLEASE`; the driver therefore checks a still-owned kernel
lease rather than incorrectly requiring the original write-lease enum. Its
small Linux control executes a real private reader and verifies that bytes
cannot be read until explicit release. That control qualifies only the test
barrier, not a native Worker.

The pending same-key MCP observation uses the real private controller lock,
as in the existing native owner qualification. The actual native bridge must
appear within ten seconds. Ping and the cancellation response retain their
original five-second bounds. This is a controlled RPC waiting boundary after
the original durable job was already published; it never creates a replacement
job or reclassifies cancellation as termination.

## Original components stay complete

Before the public lifecycle cases, the unchanged original producers run
against the actual nineteen-role installation and the frozen Runtime source:

* `tools/qualify_hia_job_launch.py` runs all 114 original/native pairs with
  `--large`, including the 512 MiB stdin and 64 MiB executable boundaries.
  No `--case` or untraced mode is used. The original extracted Runtime launch
  oracle has SHA256
  `6f0836c7877dca4b0b9466375c52674b15524b226ee2fef8cfed1ce9241f2626`.
* `tools/qualify_hia_job_cancel.py` runs all 79 cases and eight invalid native
  frames without a selector, including real pidfd signal ordering and durable
  receipt trace checks.

The original producer source bytes and their import dependencies are pinned.
The unchanged producers keep their own 30/15/5/3-second process and fixture
bounds. Each full component invocation additionally has a 3600-second outer
owner observation bound; this does not change any inner case deadline. The
private producer fixtures use explicit umask 0022. Historical launch evidence
is used only as a frozen case-name inventory; its successful result and old
native image are never inherited.

The native Worker retains its installed 120-second deadline. Public completion
keeps the existing 180-second client bound. Native control invocations keep
their original 15-second bound and terminal observation has a separate
30-second absolute bound. Both completion and terminal observers recheck the
deadline after an invocation returns; a late successful response fails the gate.
There is no timeout-increase flag and no subset-success mode.

## Completion remains bound to the original job

Every same-key artifact poll must preserve the complete immutable inventory
captured at publication, including the poll that first returns completion.
The existing completed schema forbids an `operation` member, and the native
pending and domain-completed responses use different request-id namespaces.
The driver therefore reads the original job's actual `stdin.bin`, complete
`stdout.log` and `stderr.log`, terminal publication and witness. The stdin must
contain the exact tool and arguments and the accepted operation's request
digest. The complete Worker report must bind that original stdin, the installed
Worker/backend/helper pins, and the exact public completed response. Identical
artifact bytes from another job are insufficient.

Discovery and public `hia_read` calls themselves use native durable jobs.
Each new explicit discovery/read request must create exactly one accounted
job; its original stdin must match that request. Its accepted responses must
retain the same operation and every subsequent poll must preserve the entire
inventory. A completed response also requires that job's full bound Worker
report and terminal readback. Repeated identical auxiliary requests reuse the
previously recorded job. The final inventory must equal the three original
lifecycle jobs plus only these individually recorded discovery/read jobs,
with all original immutable record bytes unchanged.

## Invocation

Use an already qualified current-native parent on the same Linux x86-64
operator host. The parent has already proved its existing self-SSH target sees
the same kernel and private filesystem. This driver does not create SSH
credentials, change a host service, or start a replacement job after a lost
response.

```sh
python3 -I -B RUNTIME/tests/hia_current_native_lifecycle.py \
  --runtime-source RUNTIME \
  --expected-runtime-source EXACT_RUNTIME_COMMIT \
  --hepta HEPTA \
  --expected-hepta-source EXACT_HEPTA_DERIVED_COMMIT \
  --parent-report CURRENT_NATIVE_ACCEPTANCE/report.json \
  --parent-report-sha256 COMPLETE_PARENT_REPORT_SHA256 \
  --output NEW_PRIVATE_LIFECYCLE_OUTPUT
```

Every process command and original stdin/stdout/stderr is retained. Each MCP
session has complete wire captures, monotonic event observations, its exact
command, terminal status and full byte pins. The report binds the complete
Store package, ordinary installed members, compiler and cold report, original
installer trace, current manifest, all nineteen roles, Worker entry/profile,
source commits/trees and import closure. These actual bytes are read again at
the final boundary.

Failure leaves `status: HOLD` and the original evidence. Cleanup releases only
the owned input lease, closes only this private MCP session, and reconciles
only jobs from this campaign's fresh controller inventory using their original
immutable identity. An unconfirmed cleanup remains a blocker. No unrelated
service, caller-selected PID, source tree or installation is modified.
If the private MCP fails its original close bound, fallback signalling uses
that original process's pidfd only. It never signals a numeric process group.
This timeout remains a failure even if the leader subsequently exits; remaining
children or incomplete pipe EOFs are not relabeled as confirmed cleanup.

## Scope of refusal controls

`tests/test_hia_current_native_lifecycle.py` checks exact parent source binding,
complete original pair inventories, refusal of selectors/untraced or old-image
results, exact RPC identity, distinct signal-versus-termination semantics,
same-key replay and completion, extra-job refusal during artifact completion
and read polling, original Worker report binding, final complete job inventory,
late terminal-success refusal, ambiguous JSON refusal, and the actual Linux
lease barrier. A separate real process control proves that close-timeout
fallback targets only its owned pidfd while retaining the failure outcome.
Synthetic receipts in those controls cannot produce a native PASS report.
The public default/false build and installation gate, historical 1146-case
protocol gate, general Runtime's 136 routes, release image verification and
production activation remain separately identified scopes.
