# Reuse, qualification and run boundary

## Reused code

| File | SHA256 | Boundary |
|---|---|---|
| certificate.py | 25b22f71a39c9da399bb564c665d0cc3f9fb9ee9cb6b7792148136b1a8fc1537 | Original WSP29 exact certificate implementation, unchanged |
| diagnose.py | 7beab15bc47db3f3ab58c42d7898e8577ce96ec3f3bfedfb31cb39843e62b724 | Original WSP29 source; worker calls only numeric_lp |
| common.py | 82c1638785f73a95b86488803eaf670dcc9db120caf449b95448b1e31357aa07 | Unchanged WSP32 provenance helpers |
| snapshot_io.py | b10cc983424d29d381d94b85500881e110085c0daaf58d702d60fe8e339d0045 | Unchanged WSP32 archive/array checks; worlds is never called |

The complete original WSP29 runner is not included as an entrypoint. It would regenerate H and solve learned, independent and joint LPs. Its old hashes and history remain intact.

The new postprocess function is mechanically derived from the original diagnose function, replacing only its signature and one numerical-call line with an explicit result argument. The new pure qualification checks this complete derivation text. Thus primal/alias/dual/RREF ordering remains visible and reviewable. The old qualification does not qualify the new loader or supervisor.

## New loader

The loader binds the complete WSP30 archive, manifest/member links, two current H hashes, all finite shape/dtype/layout observations, +1 bias word, state order, masks and action maps. It reads only H, masks and the two law terminal arrays: eight NPZ arrays over the two worlds. It directly compares terminal point rewards with the exact rational values of those stored words.

No model source is imported, no policy is constructed, and no state or transition graph is regenerated. Known graph hashes are provenance fields inherited from the bound archive and previous WSP32 audit; WSP35 does not claim a new full graph normalization or Bellman recomputation. Both worlds share the same 49-coordinate B in the independent capacity problem.

Mother A is bound by its gzip SHA and canonical checkpoint SHA. B is extracted directly from the known JSON head schema. Input byte hashes are checked again at completion. Neither B nor any other source parameter is written.

## Sole numerical worker

The coordinator reports both original-B diagnostics and constructs exactly one independent-law G. The sole numerical worker binds its source, input hash, Python/NumPy/SciPy versions and bundled HiGHS image, then invokes unchanged numeric_lp.

The original numeric_lp callback supplies READY after float-matrix assembly. The parent starts its monotonic timer before GO and accepts only complete RESULT plus process exit within 30 seconds. The result file is matched to its SHA, input/protocol/G/backend identity before exact verification. No result from a timed-out worker enters the proof path.

Nonempty independent input always receives the one prescribed numerical attempt, retaining the original fixed-call rule even if original B or an alias already yields a certificate. Learned and joint receive zero calls. The wrapper never falls back to the old three-problem runner.

HiGHS time_limit, supervisor acceptance deadline, RREF soft guard, child wall budget and operator budget are separate. The outer launcher kills the entire scientific process group on its 180-second timeout. The exclusive task claim is created once; uncertain dispatch never triggers a new attempt.

## Qualification actually performed

One preparation job ran 15 pure checks. It tested exact label polarity/ties/masks, numeric-status independence of certificates, tiny wrong signs, scaling including bias, alias stationarity, a small positive dual upper bound, deadline ordering, complete certificate-source derivation and the absence of model entrypoints. One two-row/two-coordinate exact RREF was used. All 13 Python files were AST-parsed.

The qualifier imported no NumPy, SciPy or model module, read no checkpoint or snapshot array and called no optimizer/native kernel. The injected solver-status dictionaries are synthetic test inputs, not solver invocations. The old WSP29 and WSP32 qualifications were not rerun.

The deadline check is a pure boundary predicate test. It does not experimentally qualify OS scheduling, process termination, pipe transport or the live HiGHS worker. Those remain subject to static review and the once-authorized real run; no successful numerical execution is claimed by qualification.

## Publication and launch

The final source hashes, qualification receipt and protocol are in PROTOCOL_FROZEN.json. Independent static review and root verification of the exact publication commit must precede execution. The launcher validates commit syntax but does not independently contact GitHub, so external root publication verification is required.

Use the existing Python at /home/qian-qi/wsp28_native_margin_20261214_5177_v1/host_run_v1/python_install/python/bin/python3.12 and its existing deps directory. Install/build nothing. The actual operator call must bind the launcher SHA, protocol SHA, publication commit, one-attempt key, CPU quota, 1 GiB memory and 240-second operator timeout.

The archive includes private feature/head/witness vectors and must remain private. Public publication selects the source, scalar/count reports, identities, receipts and mathematical interpretation. A failure or unresolved capacity result must be retained without a new solve or changed target.

## v2 failure-accounting repair

Independent review identified a v1 receipt defect before scientific execution: exceptions after GO could bypass the outer progress update, leaving FAILURE.json with an incorrect zero LP-call upper bound. Revision v2 passes the shared progress dictionary into the supervisor. It records launch attempts before Popen, actual starts after Popen returns, and a conservative LP upper bound of one before writing GO. Confirmed returns are recorded only after the complete returned-result binding passes.

Four mocked control fixtures cover Popen failure, early close after GO, malformed RESULT after GO, and failure to write the supervisor receipt itself. They create no real worker or optimizer. The six v2 checks retain the 15 v1 checks by exact unchanged-core identities, for 21 cumulative preparation checks. Neither revision has run the actual scientific dataset. The live OS scheduling and HiGHS execution boundary remains a once-authorized execution requirement.
