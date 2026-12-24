# Fixed-version completed-close stdio regression

**Verified on a Colab CPU runtime: the original limitation was reproduced and the completed-close repair passed the fixed regression.**

The observed environment used Python 3.13.18, Torch 2.14.1+cpu and safetensors 0.8.0. The original Compute owner confirmed execution stopped, collected the artifacts and released the allocated runtime. [The public validation summary](COMPLETED_CLOSE_STDIO_V1_RESULT.json) records the exact source versions and scope.

[experiments/weight/completed_close_stdio_v1.py](completed_close_stdio_v1.py)
runs the real worker's original `--stdio` entry with the existing
[public CPU fixture](../../workers/weight/tests/fixtures.py). Real installed
Torch and safetensors are required. Missing dependencies fail the experiment;
there is no fake provider or skipped-success path.

## Frozen source versions

Baseline: public runtime commit `8851e60101ab33a1418e14145c66c67141036a0f`.

Each package contains exactly thirteen Python files: `worker.py` and the twelve
`weight_runtime` modules listed in the experiment. Only `transport.py` changes
between versions. The fixture, entry and existing providers remain unchanged.
This is a fixed-version reproduction experiment, not a moving unittest.

| Input | SHA-256 |
|---|---|
| Original thirteen-source package | `969bf13fc6e388f6d0a2b9117e83972748a53fd7c81f2f981cbadde80c9216e1` |
| Repaired thirteen-source package | `44a043003a93e85da426f03bbb6955bd0e6a6e008a6e44c8ce95728c28f6c622` |
| Original transport | `0fa4501b5436751412aa31edbc35fc9adab1ed99faacf2a9deb17fefff571146` |
| Repaired transport | `60f4f1ef683254a16d8f34b0a174874ca6eb938ed5d932f8055deb717452ae37` |
| Public fixture source | `c0f8577e3f1eacf777b060bd9a4260865863422cf9182787284d63dc94e4ee96` |
| Cloud-compatible experiment, 26,508 bytes | `aa3f2ea58dd66274ac1b9ea5ef95951ab305a9691c6c17abb162f24e02f6eeb5` |

Package identity uses the existing compact, sorted JSON map of relative source
paths to their SHA-256 values. Tests, documentation and this experiment are
outside that digest.

## Fixed observations

| Mode | Requests | Worker processes | Purpose |
|---|---:|---:|---|
| `r1` | 9 | 2 | Observe the original reopen and cached-close limitation |
| `r2` | 28 | 7 | Check completed-close replay and recovery controls |

The repaired mode checks exact historical responses without reloading a withheld
test fixture, fresh-operation refusal, body conflicts, pending-only preservation
and an inconsistent close identity. Pending and malformed-record fixtures are
explicit engineering controls, not physical crashes at every instruction boundary.

Close checks keep stdin open while waiting for actual worker exit; EOF cannot
hide a cached-close defect. Only the declared initial pending-control phase uses
EOF. There are **zero model forwards and zero parameter edits**. Loading the public
fixture still performs ordinary Torch bookkeeping. These observations do not
measure model quality, generalization, training benefit or production eligibility.
Zero consumed budget does not qualify exhausted-budget recovery.

## Required original-owner cleanup

Run through the original Compute owner and its dedicated job process group.
Bootstrap, experiment parent and workers must inherit that group. Workers use
`start_new_session=False`; local failure handling kills the known worker PID and
waits for that actual PID.

**Complete process-group cleanup on terminal cleanup, timeout and cancellation
belongs to the original owner.** PID-level cleanup is not a substitute for it.
A standalone invocation without that guarantee does not establish the required
lifecycle qualification; do not introduce a replacement owner.

The parent uses `-I -B`; workers use the same Python with `-E -B -u`.
Do not add `-S`: actual site-packages are needed. Parent `-I` disables user-site,
while child `-E` does not itself do so. Record dependency origins under the chosen
environment and flags.

The original owner launches each mode separately, with absolute source/output
paths and fresh outputs outside the source trees:

    PYTHON -I -B experiments/weight/completed_close_stdio_v1.py --worker-root ORIGINAL_PACKAGE --output-root NEW_R1_OUTPUT --revision r1
    PYTHON -I -B experiments/weight/completed_close_stdio_v1.py --worker-root REPAIRED_PACKAGE --output-root NEW_R2_OUTPUT --revision r2

Each worker root also needs the unchanged `tests/fixtures.py`. Keep module sources
free of bytecode caches. The script checks fixed counts, request deadlines and
elapsed limits; the owner enforces the whole-job hard deadline and group cleanup.

## Result interpretation

Require successful protocol assertions, `RESULT.complete`, the mode-specific
status and the original owner's actual terminal exit together. A worker can exit
zero after an error response. Outer cancellation, timeout or publication failure
overrides an earlier result; completing the `r1` observation is not a durable-close
qualification.

Generated records contain local execution paths. Retain them with the execution
owner and publish a short general summary only after actual termination is
verified. This experiment does not independently qualify full MCP, socket,
job-owner or native-client lifecycle behavior.

## Actual evidence review

The original mode completed all 9 requests across 2 worker processes. The repaired mode completed all 28 requests across 7 worker processes, including 6 historical response replays and 13 expected error responses. Every worker had an observed zero exit. Six repaired close phases exited with stdin still open; the seventh phase was the explicitly declared EOF setup.

The complete 203-file archive was collected and each original payload was independently read and checked, including all 29 staged source files and all 37 request/response pairs. The final summary, actual process results and original owner closure/release records agreed. Raw generated paths and logs remain with the original execution owner.

These two modes perform different workloads. Their elapsed times are not a performance comparison. The experiment's scope remains the fixed generic stdio lifecycle; it does not measure learned-model quality or complete a physical-crash qualification.
