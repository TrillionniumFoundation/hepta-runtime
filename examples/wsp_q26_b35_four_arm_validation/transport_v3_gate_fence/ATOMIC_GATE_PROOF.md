# Atomic fence for the original v3 scientific gate

## Bound source and observed transport state

The original request is job 1a275cf71b8-10ced-1a9dd, digest 6be81ee28f8ffea683dfb23a18a2890a7931c814287e0efca5598ae9174945e8. It binds publication 8da02f320c25695967ac3324997d1f1353ad6907 and protocol 3a73d25bcdbdeed40ff6ddfc8580817a6465292746b0eada48f5e0f0e4e697df. It was dispatched exactly once and returned launch_unknown. Subsequent separate read-only queries found neither its remote job directory nor the fixed attempt_v2 directory. These observations are non-atomic and do not by themselves prove non-execution.

The bound original host_launcher.py has SHA256 382418020ddd84bcff7fece265785089d86d9119bf6b2204be1a0b5b780383ba. Its main performs ATTEMPT.mkdir(mode=0o700, parents=False, exist_ok=False) as an unconditional top-level statement at line 34. Its sole scientific subprocess.Popen is inside a later try block at line 76. The mkdir is before that try and before ATTEMPT_CLAIM.json or any scientific child is created.

The launcher imports only the standard library. The exact outer preflight validates source and Python identities and then execs this launcher; it does not run the neural model. Inspection of the ten bound project runtime modules found no operation that removes, renames or replaces the claim directory. The AST operation census has one syntactic .replace call in profile_runtime.py; its explicit isinstance(v,str) guard makes it string redaction, not a filesystem operation. No model code is imported or run by this proposed fence.

## Gate theorem

Let D be the exact original claim directory, /home/qian-qi/qvi_readout_20261214_5177_v1/native_recovery/q26_b35_four_arm_science_attempt_v2. Assume the bound program runs with the verified source bytes, the parent directory binding is stable, and no unrelated actor removes, renames or replaces D.

1. Every scientific child of the original request is preceded by successful exclusive mkdir(D).
2. Once the original request creates D, the bound program never removes it.
3. An independent exclusive mkdir(D) can succeed only when D does not exist at its atomic linearization point.

Therefore, if the fence's exclusive mkdir(D) succeeds, the original request has not previously crossed its scientific gate under these invariants. Any later original request reaching the same mkdir must fail with an existing-path error before entering its scientific try block or launching the scientific child. An original operator process may still exist, perform metadata preflight, or later exit with an error; no claim of global process quiescence is required or made.

If mkdir(D) instead reports that a path exists, the fence has proved neither historical non-execution nor future exclusion by its own action. It must not overwrite the path, remove anything, or create a purported fence receipt inside it. It only records metadata and retains the original execution uncertainty.

This theorem describes the bound application under the stated directory-persistence invariant. One OS operation cannot establish that no unrelated actor previously removed application state, nor can it protect against a future outside removal of the fence. The task therefore retains D and forbids cleanup or reuse of it. Historical operator outcome remains unknown; it is not relabeled a successful or failed numerical experiment.

## Single proposed operation

science_gate_fence.py checks the exact original protocol, launcher, outer preflight and every protocol-bound source. It creates a separate unique metadata context, records the original job-directory and original system/user unit metadata, and attempts precisely one exclusive mkdir of D.

On success it writes a distinct SCIENCE_GATE_FENCE.json with exclusive creation, fsyncs the file, D and its parent, and records the original unit/job metadata again. It does not create ATTEMPT_CLAIM.json, call the original launcher, start a model, create candidate parameters, invoke a solver/native kernel, send a signal or delete a path.

On an existing-path result it only records observations. On an I/O error after mkdir, D remains in place and the incomplete receipt is retained; no automatic retry is permitted. If the operator transport itself becomes unknown, the controller inspects only this same fence job and its fixed context/path. It does not submit another fence request.

Original system/user unit observations are recorded separately from the atomic gate result. Their absence does not substitute for mkdir success. The gate theorem does not depend on a global process scan or on proving every unrelated process is idle.

## Accounting and authorization boundary

Until a complete successful fence receipt is obtained and its stated invariants accepted, retain the original v3 request's confirmed zero and possible upper bound of 2008 model predicts, 2008 hidden audits and two candidate writes. The proposed fence itself has zero model, array, LP, native and scientific-child calls.

A successful fence closes the original request's scientific gate under the theorem; it leaves the historical operator launch outcome unknown. It does not authorize any replacement experiment. A future experiment must use a separately reviewed new key and a different exclusive attempt directory because D remains fenced.

The unique request has one CPU, 256 MiB and a 90-second operator limit. At most four read-only systemctl calls have individual four-second limits. The source was parsed/compiled only; no fence or new science has yet been executed. The prior 39 toy checks were not repeated. Root must review the frozen request and issue GO before execution.
