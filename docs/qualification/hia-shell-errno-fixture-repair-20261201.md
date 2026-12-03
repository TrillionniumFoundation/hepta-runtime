# Explicit zero-errno input for the original shell fixture

## Observed failure

The [shell-process job at source `5816391b`](https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/46636846141/job/142605481708)
failed the existing `all_overlong_path_fresh_errno_zero` comparison. The
unchanged Rust owner reported `Resource temporarily unavailable (os error 11)`;
the case already required errno zero. The original fixture process returned
normally and did not time out. The other 37 real-process cases passed. The
fresh original build and all 21 original tests had also passed.

The complete failed artifact is retained with SHA256
`1782c66f583f5d3188d73719481ce5a169e069ded64a35834955f0456de68222`.
That observation remains a failure of the old implicit fixture precondition.
It is not reclassified as a passing comparison.

A fresh process does not guarantee a zero value in the thread-local errno cell
of the Tokio worker that polls the owner. In the all-overlong-PATH branch, libc
can preserve that incoming cell when executable search fails. A local direct
libc probe preserved each supplied value 0, 11, 13, 2 and 40. That probe used
local libc 2.41 and is not evidence that the original CI image used that libc.

## Change and comparison boundary

The case now supplies `fixture_poll_errno: 0` as an explicit test input. The
fixture admits only an integer in 0..4095, includes it in the initial event, and
temporarily sets that value for each synchronous poll of the original owner
future. A poll-local guard restores the entering thread's value on `Ready`,
`Pending`, or unwinding. The pointer is reacquired for every poll, so no pointer
to one thread's errno cell survives a pending future or executor migration.
The release profile aborts on panic; an abort does not run the guard's destructor
and does not resume the executor.

The optional input is absent for every other registered case. The absent path
awaits the original future directly. The 11 complete original source files,
owner bodies, extraction boundaries, 21 original tests and original build
profile are unchanged. In particular, the spawn error is captured in an owned
`io::Error` before subsequent cleanup awaits. The fixture never rewrites the
owner's result or its reported errno.

The original `spawn_errno = 0` assertion remains. Both the actual complete stdin
stream and the initial event are checked against the declared input; booleans
and floating-point values cannot impersonate integer zero. Nonzero inputs in
the new controls are sensitivity checks of the test transport. They do not
extend the native owner's declared comparison domain to arbitrary ambient libc
errno.

## Actual local validation

The repair was built with the exact Rust 1.95.0 reference toolchain and original
locked production dependency union. The unchanged strong reference reader
admitted 53 dependency packages, 3,776 dependency source files, all original
source bytes and all 21 original tests. Fresh release construction took
68.300285 seconds within its original 240-second limit; the complete original
test process took 73.389771 seconds within its original 180-second limit.

The resulting original executable has SHA256
`c8f8aa475a7f2cfd9f4c58930d9da3ec4fc75090c5ca538530cd3f9e58afed7b`.
Its admitted build report has SHA256
`ee2edfe43d78bf15c1241ffd284db7306cfd3018e28cbad11be20b0bd094e14f`.

A fresh native process fixture was built from the original pinned Hepta
`d3e2c90173cf733e42b299d0c4274df4b593a12f`, whose full 1,080-file compiler input
inventory was checked. Its newly built B1, B2 and B3 images agreed at
`bfd603dd2b40974d2083b567b4295fb3975938da8435dd636514fc197c485de0`.
The native executable has SHA256
`3212c106b71392ed4126af713334ee1f8f8c0c7989c3f5aef2d759e30f7adfc6`.

All 38 registered real-process cases then ran against the fresh native and
original executables, with two workers and the unchanged 180-second comparison
budget. The process run took 41.443845 seconds. The unchanged strong reader
subsequently admitted all 38 comparisons and the exact fresh original build.
The complete comparison report has SHA256
`49e5bbb9a622b305ff036ade5dba8c049d35b0daa6494a423a31046bceed697d`.

The local test source explicitly combines the pinned original owner and
production metadata files with the current fixture, native inputs and evidence
readers. Earlier local attempts that used the current repository's Cargo.lock,
or omitted native source files from that test root, were refused by the strong
reader. Those failed reports remain retained; the reader was not weakened to
admit them.

The new controls run actual original subprocesses with inputs 0, 11 and 13,
requiring the matching observed errno and complete delivered input bytes.
Five malformed inputs must fail at fixture admission, before any owner event.
Four coherent changes to the initial event must fail the reader even when the
raw JSONL and parsed event record agree. All 12 controls pass on the fresh
source-bound executable. They are an additional 30-second gate after original
build admission, before the existing full 38-case comparison. All prior cases,
source controls, timeouts and artifact paths remain.

The existing complete physical evidence controls also ran unchanged against
the retired 38-case corpus: 27 audited reader processes (two positives and 25
refusals), plus two recipe-substitution refusal processes, passed in 30.871826
seconds within the original 180-second check. Their independent reader verified
the complete mutation inventory and fresh original build binding. The 17
preparation controls, 16 transport controls and 12 existing spawn-observer
controls also passed after the follow-up changes.

This local validation does not declare the complete shell-process workflow,
whole runtime, current production dispatcher, or matching-source whole native
compiler qualified. Those retain their separate complete gates. No installed
runtime has been changed or activated by this fixture repair.
