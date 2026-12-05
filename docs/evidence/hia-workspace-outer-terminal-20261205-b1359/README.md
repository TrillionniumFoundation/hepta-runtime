# Workspace outer terminal settlement: explicit successor source

This is a source-and-finite-control successor to Runtime `db012d719a941d6777da8c21a32a6efc848fb479`.
That original candidate and its original push run `47467817812` remain unchanged.
No ref or additional workflow run is created for this successor.

## Concrete defect and correction

The original outer observer could first retain a child's `UNKNOWN` result and then
write `FAILED` after a later source-root or physical-readback exception, using only
supervisor exit and process cleanup as its reason. It also treated an absent,
null, boolean, or unregistered child status as a settled failure after cleanup.

The successor changes only two sites in `launch`: it requires the exact string
status `PASS`, `FAILED`, or `UNKNOWN`, and every reader exception leaves the
outer status `UNKNOWN`. It retains the original child and owner records.
The normal complete-result path still reports authenticated success or known
failure. All other 33 source definitions are unchanged.

The scoped workflow changes only the complete observer SHA256 literal to match
the new bytes. Its actual commands, all budget limits, F3/D3 selectors, three
artifact helper files, source scope, and admission conditions are unchanged.
The additional standalone control file is retained for explicit source-only
execution; it is not silently added to the current running CI's count.

## Actual finite observations

The frozen 10-method control executes the original complete outer
`try/except/finally` and eight original helper bodies, with explicitly synthetic
process and physical-reader interfaces and real exclusive SUMMARY file writes.
It imports no production module and creates no product-native child.

The old subject was run once and produced the predeclared ten failing
observations across six test methods and their subcases. Its original owner
records that failure. The corrected subject was run once and all ten methods
passed. Each Python control child used the unchanged original 120-second
qualification and 3-second cleanup owner. Both owners recorded leader reaping,
ECHILD, no remaining direct children, and no cleanup error.

The original comparison RESULT records 339831305 ns (0.339831305 seconds).
The execution tool's separate waiting duration is not the measurement.
All five frozen source files retained their complete bytes and physical identity.
All 15 original result, source, owner, request, and log files (26021 bytes) were
read in full and independently stored/read back as Git blobs. Exact source and
workflow forward/inverse relations are included.

## Qualification limits

These are finite Python source controls, not business45, native artifact26,
installed MCP, provider, or parent qualification. The process and source
interfaces inside the control are explicit fixtures, not authority receipts.
The actual outer owner receipts apply only to those Python controls.

The original installed test owner remains 1800 + 3 seconds, with its existing
20-second wall, 10-second CPU, and 256 MiB native call limits. No new time window,
retry, release metadata, installation, or success is supplied by this change.
The existing host Python active-file, filesystem/request custody, and loading
responsibilities remain in scope as before. This does not claim full host
retirement.

The original F3/D3 common experiment continues separately; a future F4/D4 or
other candidate must be admitted and run as its own complete pair.
