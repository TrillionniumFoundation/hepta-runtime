# Cleanup controls before fixture initialization

The exact `f0e1b210a3ec23ce5908a80e4e522b2a71869a6e` fresh-Agent
control job [144035678037](https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/47042965727/job/144035678037)
failed at the cleanup fixture's `marker.is_file()` assertion. The original
200 ms remaining cleanup window reserves half its time for reaping. It can
therefore kill a correctly owned interpreter before that interpreter reaches
the marker. Requiring fixture initialization inside that window contradicted
the cancellation behavior the test was meant to check.

The retained reproduction adds an 800 ms delay only to the synthetic child
fixture, before its marker. The unchanged original test fails at that same
assertion after 0.103042218 seconds, although its actual child has return code
`-SIGKILL`, confirmed cleanup and `ECHILD`. No product code was modified for
the reproduction.

The corrected control deliberately exercises that slow startup. It requires
the marker to remain absent and independently calls `waitpid` for the exact
recorded child to confirm that it has been reaped. It also retains the original
200 ms remaining window, 400 ms observer assertion, negative exit, and cleanup
checks, and adds the exact shared deadline and signal-before-reap assertions.
The product's three-second cleanup maximum and all production bytes are
unchanged. The other controls still require a completed first job and one
shared clock for a later timed-out job, and forbid launches after exhaustion.

The complete original protocol, RPC and cleanup gate passed **25/25**, with
zero failures, errors or skips, in 1.689 seconds. The earlier partial 15-test
local invocation is not represented as the full gate. These are observer
controls with no model requests; they do not qualify an installed release or
actual fresh Agent. The original hosted failure remains in the linked run.

`original-control-reproduction.json` and `complete-controls.json` retain the
original failure, actual child receipt, complete test output and source hashes.
