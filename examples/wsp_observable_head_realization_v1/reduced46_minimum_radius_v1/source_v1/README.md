# Reduced46 necessary minimum-radius bound — source only

One new 340×148 LP uses exactly the 46 positive supports fixed by the previous independent audit. It is a relaxation of the original 18655 comparisons. The original full minimum-radius SIGKILL attempt is preserved and never replayed.

Primary inputs are the immutable 105780-byte audited reconstruction and original 162370-byte A gzip. Original full H and row-table checks are inherited from the independent audit, not rerun. Runtime decodes only43 distinct H49 rows, validates the original Q147 readouts/margins and the old audit q/beta, then asks one HiGHS run for new dual multipliers. No warm start and no original solution is passed to HiGHS.

The original radius_certificate.py, capture_io.py, execution_profile.py and numeric execution-profile JSON are byte-identical. The sole adapter change is30s→10s. Reduced primal vectors stay private and are never encoded, proposed or certified as a full18655 feasible candidate. Only exact necessary lower bounds transfer.

Use run_owner.py with the root-frozen actual request path and SHA, once only. Root materializes four absolute paths and an approval commit without changing objective, rows, input pins, solver profile or budget. Source and owner PID/start/namespace binding precede all scientific input.

Child AS768MiB/CPU55s and owner AS128MiB/CPU5s share one CPU. The owner temporarily retains inheritable hard ceilings with strict soft limits, then lowers hard limits after its sole Popen. Science acceptance60s, child alarm70s, owner acceptance80s/reap5s, external hard wall90s. Child stage receipts record its own ru_maxrss. Kill causes remain unproven unless independently established.

Public output contains aggregates, hashes and necessary scalar bounds. H words, supported-row contents and solver/q vectors remain private. Exact-real closed and strict first-index domains are separate from actual F64 execution. All model adoption and whole-F64 exclusion fields remain false.

Preparation runs only AST/JSON source checks. No LP, numeric qualification, model, candidate, DP or HIA execution is part of this source delivery.
