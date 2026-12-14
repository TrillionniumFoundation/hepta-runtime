# Official 10M VM ledger supplement for both report encoders

This package adds strict VM evidence for the existing regular and indexed HIA report encoders. It changes neither HIA source nor native image. It does not execute a native image or the original Rust oracle.

| Frozen component | Existing native calls | Historical raw VM comparisons | New 10M candidates | Completed full-buffer comparisons with original ledger | Budget stops |
| --- | ---: | ---: | ---: | ---: | ---: |
| Regular report | 175 | 169 | 169 | 169 | 0 |
| Indexed report | 214 | 206 | 206 | 205 | 1 |

The historical report qualifiers called the internal `_Machine` with a 12,000,000-step ceiling and did not call its original execution ledger. Those historical records are retained unchanged. Their counts must not be described as passing the official 10M limit or ledger.

The indexed `query-256` case stops at step 10,000,001 under the original VM's finite step limit. Its official status is `budget_exceeded`. It is excluded from the 205 complete comparisons. Its retained native result and original Rust report remain unchanged. The partial VM output/workspace and original budget ledger are retained; no successful completion or resource cleanup is claimed for that interrupted observation.

## Fixed inputs and verification

The unchanged Hepta commit is `09b54a915d22d268cb8912600b91783923da9c87`. The 57-file exact input closure is in `HEPTA_LEDGER_INPUTS.json` (SHA256 `e504e8d14ad8cdef67ebd6033dcabcd5cb245ddcf91008bd5213f9c7ca34c49d`). Every file is checked before execution, every actually loaded Hepta module is checked, and all captured inputs are checked again after execution.

Each run uses 10,000,000 steps, 128 MiB owned heap, call depth 128, and three distinct negative-ID external roots. Returned values and the complete input, output and workspace bytes are compared to the previously retained native observations. Each completed execution calls the unchanged `_Machine.report` and therefore the original execution-ledger validator. Completed executions have no live owned buffers or local loans, and allocations equal frees. Budget stops also call the original ledger with their actual stop status.

The existing source/image identities are:

| Component | HIA source SHA256 | Native image SHA256 |
| --- | --- | --- |
| Regular | `1e1f0221d2f7ddee2787604f4d82a52e83a99d283ece1a0399cd2e1fb3c2ae9f` | `521458240b4d08de4dd5c9a5fab8dc437b550e04b021bc22d073aed426ad84e7` |
| Indexed | `4324d339d22f0958149bf94f24cd6edbc37f5c1abd06a5773cb2683157f64d78` | `58b49d8dc75bcfcd7dafe995f3f9f518d0c5749c72c6e94fac677ef5c757c8e0` |

The earlier native images retain their fixed Hepta09 and development B3 provenance. This supplement invokes no compiler, does not alter compiler/VM guards, and does not establish compatibility with another Hepta revision.

## Portable replay

Run from a checkout containing the published `report` and `report_indexed` packages:

```sh
python3 -I -B replay_reports.py --hepta /path/to/unchanged/Hepta09 --regular-package /path/to/source_map_v1/report --indexed-package /path/to/source_map_v1/report_indexed --output /new/empty/output
```

In the published `source_map_v1/strict-vm-ledger/reports` layout, the defaults resolve to `source_map_v1/report` and `source_map_v1/report_indexed` by walking two directory levels above this script. Explicit `--regular-package` and `--indexed-package` paths remain accepted, including when this package is copied elsewhere. The recipe checks the frozen source, image, original native gate and archive hashes, safely extracts retained buffers, and calls `strict_vm_replay.py`. It requires the exact 169/169 and 205/206 outcomes, including the named indexed budget stop. Replays observe the same corpus and are not additional native, original Rust, or distinct semantic coverage.

Evidence contains both complete result documents and every per-case official VM ledger, including the budget-stop partial buffers. Original complete native buffers remain in the two component packages and are not duplicated here.

This is a development evidence supplement. No public route is registered; production qualification, whole-runtime replacement, and permission to remove the old stack remain false.

## Default-path correction

The audit integration corrects only the two default package paths. The original complete replay records above remain bound to commit `6510eaebb3041b0af5de66c943a034db5a673517` and its explicitly supplied component paths. The corrected defaults and explicit overrides were checked through the actual argument parser; no VM, native image, compiler or Rust oracle was rerun for this path-only change. All replay bodies, input pins, comparison rules and budgets are unchanged.
