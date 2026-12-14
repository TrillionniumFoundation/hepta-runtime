# WSP31 cloud transport

Prepared for one Kaggle qiqian CPU request. No WSP31 plan or execute has been
submitted during this preparation. The scientific source remains commit
798e28c5a0717a40a89762629edbf7be85417296, protocol
f448b7a342e79096c83fbb28fcc0d8c310a2cf7860733487a3e9212d7cc6ee57.

## Route and resources

The installed fixed hepta-compute release rejects Colab timeouts above 600
seconds. This restriction is respected. Historical raw fit+development
forward time was 112.5087 s and anchored time 111.7271 s. Four full forwards
therefore estimate 448.4717 s; adding the four declared 30-second solver
limits gives 568.4717 s before setup, Fraction certificates, and artifacts.
These are historical resource estimates, not new model results or a claim
of equal hardware speed. Only timing fields were read from the old private
receipt; no historical per-sample arrays influence R/E or the experiment.

A read-only Kaggle qiqian CPU2400 evaluation at 2026-12-14 13:53:29 UTC returned
authenticated=true, ready=true, blockers=[], with the targetless-new-title
submission route. Allocation remains subject to the normal fresh plan checks.
There is no provider/account fallback, WSP27 query, or WSP27 resubmission in
this transport.

The provider request has an outer limit of 2400 s. Preparation must finish
within the 400 s science-admission budget; a 400 s alarm initiates refusal
and cleanup, and no science starts after that budget. Pending I/O or process
reaping can require cleanup time, counted within the outer limit. The
scientific inner deadline stays 1800 s, and its sole child has a separate
1880 s hard cutoff using process-group SIGKILL and direct-child reaping.
The work deadline is 2280 s, leaving 120 s within the provider limit for
finalization.

The CLI has no numeric core-count/RAM flags. The payload enforces one CPU
affinity and a 4 GiB RLIMIT_AS before each fresh child interpreter executes.
RLIMIT_AS is an address-space cap, not a provider physical-memory allocation
claim. Thread limits are fixed before the scientific interpreter imports
NumPy. Scientific limits remain 472 oracle batches, at most two LP and two
conditional QP runs, zero backward calls, and zero test scoring.

## Exact source, inputs, and dependencies

CLOUD_TRANSPORT_PINS.json binds 45 source files and 14 original public inputs
by SHA256 and bytes. CLOUD_SOURCE_ACCESS.json records an anonymous 45/45
matching read of the published source commit. Original input identities
also match the unchanged scientific protocol.

The payload verifies the public Python 3.12.16 standalone archive, extracted
ELF, and interpreter version. It fetches the exact official PyPI NumPy 2.3.5
and SciPy 1.17.0 CPython312 manylinux x86_64 wheels and checks full wheel hashes.
Installation uses local wheels with --no-index, --no-deps, and --no-compile.
The installed HiGHS extension must match the already qualified SHA
7661f5a0433c6ab11b6612393f2e8100c7e9e4a05baf724aa861ff051343eb5e.

All sources, public original files, and dependencies are prepared before
science starts. No parameter arrays are embedded in the payload. Old private
feature/per-sample archives are not uploaded or read by the cloud job.

## Single attempt and failure retention

A fixed create-only cwd/wsp31_qvi_attempt_v1 claim prevents a second scientific
invocation in the same working directory. Public run/log files and private
parameter/per-sample outputs remain in that persistent attempt directory.
There is no automatic TemporaryDirectory deletion of these results.

The three declared artifacts are:

- wsp31_qvi_public_evidence.zip
- wsp31_qvi_private_evidence.zip
- wsp31_qvi_attempt_receipt.json

Two explicit nonfinal ZIP placeholders exist before science, then are replaced
atomically by allowlisted archives. A separate minimal receipt is written
before launch and before packaging. Independent packaging error handlers keep
original files, receipts, and any valid placeholder/archive. Failure does not
authorize another model invocation.

Only the public archive is suitable for public audit publication. The private
archive and raw private_run directory contain parameter/per-sample arrays.
A placeholder or ARTIFACTS_CREATED message is not scientific acceptance.
FIXED_CASES_OBSERVED means both fixed cases produced reports; accepted is a
per-case result. Persistent provider files are not considered collected until
the router verifies retrieval.

## Validation and dispatch

Four transport checks were sealed before one execution under the existing
ROG Python 3.12.16, and all passed in 0.72 s: actual affinity/address-space
enforcement; hard process-group timeout with no surviving sleeper descendant;
array/symlink boundary refusal; and injected packaging failure preserving
original logs, toy private audit, minimal receipt, and valid fallback ZIPs.
There were two direct children and one sleeper descendant, no model/data load,
no forward, no solver, and no source download. This is transport qualification,
not an efficacy experiment. See transport_qualification_v1/SEAL.json and
RESULT.json.

The independent final review reports no blockers. CLOUD_REQUEST.json contains
the exact plan/execute/inspect/collect argument vectors and source SHA.
Root reviews the plan binding and dispatches the single request. All three
artifacts must be declared and collected; collection is capped at 128 MiB.
execute, inspect, and collect take --request-id; inspect has no --json flag.
An unknown submission is observed through its original identity, not replayed.
