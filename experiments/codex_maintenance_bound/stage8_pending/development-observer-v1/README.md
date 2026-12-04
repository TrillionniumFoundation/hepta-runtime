# Independent development observer — pending native qualification

This checkpoint implements a separate observer for trusted upstream Codex
development tests. It is not a change to the frozen maintenance experiment,
the registered maintenance MCP adapter, its model selector, its token budget,
its permissions, or the product Runtime/Hepta pair.

## Preserved failed results

The original Stage 8 five-project gate on the 5,412-file source manifest
52c82de3e2542678ad6ddc9c71345d8b1c86eb514632fbff08d3a3e972296d06
remains failed: 3,426 executed, 3,347 passed, 77 failed, 2 timed out, 15 skipped.
The original 1,800-second work / 3-second cleanup limit and original nextest
60-second default / one retry were retained.

The original 16-GiB RLIMIT_AS V8 causal control also remains failed.
Its two actual attempts each requested a 51,539,603,456-byte PROT_NONE /
MAP_NORESERVE mapping and then four 34,359,734,272-byte mappings. All returned
ENOMEM under the actual 17,179,869,184-byte address-space cap. The control aborted while reserving the original native CagedHeap. No private
maintenance task was executed. This is evidence for this one original library
case; it does not by itself classify every Code Mode failure.

The complete original syscall trace is 604,758 bytes. The readback report is
82,157 bytes / SHA-256
5f3f3d480b265240279d7ac82f0ff63fb1dc78e61560d35d1d72746f8cb08308.
The original trace-parent report is 89,898 bytes / SHA-256
85f5baf46424224c788f265fc099b4ca6f6852a324d839656240a9d2f68e0e69.
The original call cost 309.201930976 seconds, including observed waiting for a
shared Cargo lock. That cost is retained; the actual nextest test body took
0.624 seconds. No model generation or input-count request was made.

## New, explicitly different development resource profile

The new observer requires an actual private H systemd unit whose MemoryMax
and kernel memory.max are exactly 16 GiB. It binds the unit's MainPID and
ControlGroup to the current observer's real process ancestry and cgroup inode.
When the kernel exposes the swap controller, MemorySwapMax and
memory.swap.max must both be zero before binding.

It leaves the inherited RLIMIT_AS unchanged and records the actual parent
and child limits. This changes the development test's address-space policy;
it does not claim that the former RLIMIT_AS gate passed. No V8 dependency,
V8 isolation feature, production retry policy, test timeout, or sandbox
permission is changed. Actual memory.peak and memory.events are retained,
and an OOM or OOM-kill delta holds the call. This is accounting for trusted
source tests, not a new confinement claim for hostile maintenance candidates.

## Adopted descendants

The proposed development owner observes adopted descendants through owned
pidfds and only reaps those already reported terminal by WEXITED. It never
reaps the main child during work, never signals a live child from this path,
and preserves the original WNOWAIT main-child observation and three-second
final cleanup. Early reaping has a separate receipt list.

The frozen original helper and isolation module are captured against their
existing full-file SHA-256 values. Their files and registered uses are not
modified. This development observer refuses mediated candidate execution.

## Qualification state

PENDING. These two new files have not yet passed their positive native
cgroup/V8 and adopted-descendant controls. They must not be used to declare
the original project gate, complete workspace, actual CLI inspection, model
provider, or maintenance comparison qualified. The original two cleanup
tests are still undergoing a separate read-only adoption observation on
their original helper; that result is not assumed here.
