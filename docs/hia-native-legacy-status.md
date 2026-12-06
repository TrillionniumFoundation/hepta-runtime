# Direct system and Python status components

These components implement the complete original direct system and Python status
loops. They are private building blocks for public execution slots 5 and 7. This
component qualification does not register those slots or qualify the public SSH
installation. Pool routes remain outside this component.

The outer HIA owner retains the original scheduler, helper acquisition order,
terminal and lifecycle projections, retry decisions and errors. Its operation
child executes one complete direct observation. Its helper capability borrows
the actual installed status5 capability and the initial process environment.
No public request supplies an image, descriptor, environment pointer or cache.

## Capabilities and ownership

The process creates one `runtime_observation_legacy_helpers_new_native` instance
with three images in this exact order: policy, SHA-256, metadata. Its other
arguments are the actual installed status5 capability, immutable initial envp
and the same process statx anchor used by all metadata consumers. None of these
borrowed capabilities is copied, reset or freed by the new owner.

Each of the four environment roles has its own lock and sticky success/failure
cache. Installed acquisitions use the original status5 cache. The raw receipt
role remains an installed-only owned clone on each acquisition. The exact role
number and the original scheduler capability bit are separate quantities:

| Role | Number | Original schedule bit | Returned FD ownership |
| --- | ---: | ---: | --- |
| Poll | 0 | 8 | Cached loan |
| Witness | 1 | 4 | Cached loan |
| Terminal | 2 | 1 | Cached loan |
| Lifecycle | 3 | 2 | Cached loan |
| Raw receipt | 4 | 16 | Caller-owned clone |

The original lifecycle-owner selection remains bit 32. The original key
predicate remains in the scheduler: the `hia-agent-` prefix followed by the
original 64 lowercase hexadecimal digest bytes. Selection alone does not make a
nonqualifying record key eligible for helper-backed scheduling.

The 128-byte helper result is `PJSER001` followed by fifteen u64 words. The
header declares the complete layout: operation, role, selection, source,
outcome, FD, ownership, error class, errno, installed epoch, environment commit,
action, installed commit and two zero reserved fields. FD zero is a valid
environment admission. The outer owner records an owned FD as fd+1 and clears
that ledger before closing it. Four cached loans are never closed by requests.
Quiescent capability teardown closes only its successful environment caches.

The initial environment is immutable for this capability's lifetime. Runtime
environment mutation is not implemented or claimed by these tests. Installed
and environment admission failures retain the original role-specific contexts,
including the complete poll admission diagnostic and original errno Display.

## Complete status protocol

`runtime_observation_legacy_status_owner_new_native` accepts the following seven
images, followed by the helper capability, actual helper registry, an exclusive
idle legacy-operation request, and the address of the actual installed cell:

1. Legacy status owner.
2. Original observation scheduler.
3. Original terminal projection.
4. Original lifecycle projection.
5. Original generic Value parser.
6. Original Value diagnostic owner.
7. Original errno Display owner.

The public factory supplies a complete `PJOOQ001` request with kind 2, pool 0,
and the original bound `PJOGR001` status body. Public status uses wait zero.
The record's `idempotency_key` is taken from the actual `PJRCR001` projection at
begin/length offsets 288/296; None and empty become an empty span.

The separate private `PJLSQ001` request has a 48-byte u64 header:

| Offset | Field |
| ---: | --- |
| 0 | `PJLSQ001` |
| 8 | Original internal wait seconds |
| 16 | Key byte count |
| 24 | Following complete `PJOOQ001` template byte count |
| 32, 40 | Zero reserved words |

The key bytes precede the same complete public template and must exactly match
the projected record key. This entry exercises the original internal waits; it
does not add a public wait parameter. The 704-byte private capability response
contains the actual 64-byte installed summary and five complete 128-byte
selection results. HIA validates their common installed epoch before deriving
any scheduling flags.

`start` copies the complete request. `poll` drives synchronous work in one poll;
WAIT means a real helper, direct observation or timer is pending. The result is
the original `PJOOR001` 32-byte header plus payload, with logical return 32 and
full extent 32+payload. A short result copy preserves the completed result.
All HIA returns are checked at their complete u64 width before a carrier status
is returned. Retained input, sequence and child bindings are checked on resume.

Completed observation bytes are copied before resetting the exclusive operation
child. Drop uses the original child cancellation and retirement paths; it does
not claim that retained workers have joined. Reset refuses an active request.
The process keeps the shared registry, helper caches, images, installed cell,
initial envp and shared statx anchor alive until all requests and loans finish.

## One-observation child

`runtime_observation_legacy_status_operation_new_native` borrows the process's
same actual read hub. Its eight images are ordered owner, wire, materialize,
command, result, Value, error, materialize-tail. The two materializers contain
the complete original STATUS_CODE in consecutive fixed chunks. They finish in
the same poll before actor submission; there is no intermediate delivery.

The private input is `PJLSOQ01`, kind 2, pool 0, body byte count, zero reserved,
wait and facts (seven u64 words / 56 bytes), followed by the complete bound
`PJOGR001`. Only the outer status HIA supplies wait and facts. Direct system and
Python plans retain their distinct original behavior:

| Route | Observation | Original absolute deadline |
| --- | --- | --- |
| System (internal route 4) | Original jobctl status wire; `operator_status=false` | Monotonic Instant plus 20 seconds |
| Python (internal route 5) | Original complete STATUS_CODE, JSON/stdin/SSH pipeline | Checked monotonic addition of requested observation wait plus 10 seconds |

The same u128 deadline reaches the actual direct actor. System Instant-add
overflow retains the private fault boundary; Python checked-add overflow keeps
the original runtime error. The outer original scheduler controls snapshot
selection, all six fact bits, terminal/lifecycle ordering and 100 ms retries.
A one-shot snapshot is not used as a substitute for the complete status loop.

## Source construction

The new owner and operation authors retain whole-source inverse proofs against
the complete previous status and legacy-read owners and carriers. Original
schedule, terminal, lifecycle, Value, diagnostics and helper images remain
unchanged. The environment capability's freestanding C is a mechanical carrier:
the HIA policy owns admission, sticky commits and rejection classes. Its fixed
compiler/flags/header closure/selected tool binaries and two byte-identical
C-to-assembly generations are retained. Production output has a single .text,
no libc/TLS or writable static state and no unresolved relocation.

`observation_legacy_status_helpers_native_bridge.S` is the exact generated
production assembly from that construction. Regeneration continues through the
normal builder; the checked-in assembly is not a replacement for its compiler
or input proof. The private test libraries contain explicit test-only startup,
clock and actor transports. They are not the production ELF.

Repository source layout differs from the historical flat qualification
directories. `prepare_observation_legacy_status_sources.py --repo REPO --output
NEW_DIRECTORY` copies only the fixed files listed in
`legacy_status_source_layout.json`. It checks complete bytes and metadata before
and after, creates independent copies, and records every path. Its output names
identify the source bundle for each unchanged author/build/qualifier entry.
This source-preparation result claims no compilation or behavioral execution.

Normal reproduction has these separate stages: author/build the helper policy,
construct its original Rust admission oracle and run the helper gate; author
and normally build the operation's three new HIA images; author/build the full
status owner with all original dependencies; construct the complete original
status Rust oracle; run `qualify_observation_legacy_status.py`. Every HIA builder
and native gate performs the original full CurrentServiceCompiler/cold admission. The
physical worker/raw-receipt products and three status inputs must come from
their normal original construction and qualification, with their complete
source/product receipts. An old receipt is never rewritten to name a new host
or build. All original per-command and helper budgets are retained.

## Qualified component evidence

The helper admission gate independently passed 64 original Rust processes,
640 semantic rows / 900 native calls, 18 raw controls, 16 mechanical controls
and four FD-zero controls. It does not claim actual helper execution by itself.

The complete direct-loop gate then passed 719 exact original Rust comparisons
in 73 processes: 348 installed Python cases, 197 installed system scheduler
cases, 96 cases over all sixteen environment subsets and both routes, 30 cases
over fifteen additional actual installed versions, and 48 first/sticky
admission failure cases. It made 9,949 HIA child calls and 1,151 actual helper
calls. All cases compare full public bytes, original helper acquisition/filter
ordering, actual SSH command/stdin bytes and the same absolute deadline.
There are 213 public wait-zero calls and 506 private internal-wait calls.

The complete original leaf inventory is retained (216 scheduler, 49 terminal,
89 lifecycle cases). Nineteen existing isolated fault/pre-admission injections
remain explicitly in their original isolated qualification scope. They are not
relabelled as actual helper behavior in this gate. Arbitrary unit-test masks
are likewise not declared to be real installed capabilities; actual environment
subsets are exercised separately. Original generic snapshot-error fixtures are
explicitly rebound as real exit/stderr inputs to both complete SSH methods.

Forty-eight additional controls passed, including complete u64 return checks,
truncated/short/growing frames, retained child tampering, guarded mappings,
cancel-before-poll and pending operation/timer cancellation, actual monotonic
clock calls, a measured 100,260,671 ns retry, and an actual helper executing
after an FD-zero environment admission. These controls mark forged callback
inputs separately from actual production images and syscalls.

Final complete-loop report: 28,078,798 bytes,
SHA256 `de460d0cd3176fdca4b975961a0e3806eeb9bfa02f96821f3528fdc8239f9402`.
It records 34,375 bound inputs/evidence entries, complete command-stream and
loaded-image/library terminal rereads, and 40.044195 seconds elapsed. The
original Rust build report is 5,172,574 bytes,
SHA256 `a91bdd7edac286b958da654c3bcbbc6f64073548f1466c758ef486b782d7fd83`.
The complete reports were transferred losslessly and independently checked
against these original full-byte hashes.

Earlier failure evidence remains separate. The environment subset test found
an incorrect new role-to-scheduler-bit mapping that an all-selected installed
mask hid; the new HIA source was corrected and normally rebuilt. A subsequent
extra timer test used the native-poll phase instead of the original no-poll
phase; only that test locator was corrected before a new complete run. No
earlier failure is relabelled as a pass. Public registration, actual SSH,
installed public legacy-status behavior, pool routes and whole Runtime
qualification remain separate subsequent gates.
