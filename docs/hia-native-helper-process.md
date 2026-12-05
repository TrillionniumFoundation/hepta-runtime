# Native sealed-helper process owner

The four HIA images own helper admission, the original child, bounded collection,
the retained cleanup continuation, shutdown and diagnostics. The C carrier
executes the requested effects and keeps actual descriptors, threads, buffers and
caller references. It does not select cancellation, retry, deadline, group-stop,
cleanup-confidence or public-error policy.

This is a private installed-image component. It does not register `process_read`
or `process_status`, qualify an SSH actor, or establish whole-service cutover.

## Authority and construction

`author_helper_process.py` binds the complete original
`src/mcp/hia_helper_process.rs` and its complete nine-test companion. It also
records the fixed Rust 1.95.0 commit and the complete identities of these standard
library sources:

| Source | Relevant original behavior |
| --- | --- |
| `std/src/sys/process/unix/unix.rs` | fork, child setup, handshake, wait and try-wait |
| `std/src/sys/process/unix/common.rs` | stdin duplication, pipe creation and null stderr |
| `std/src/os/fd/owned.rs` | descriptor clone with `F_DUPFD_CLOEXEC` |
| `std/src/sys/fd/unix.rs` | one-shot read/write, descriptor destruction |
| `std/src/sys/fs/unix.rs` | `fchmod`/open retries and non-retrying seek |
| `std/src/sys/pipe/unix.rs` | Linux `pipe2(O_CLOEXEC)` without an EINTR loop |
| `std/src/sys/net/connection/socket/unix.rs` | `SOCK_SEQPACKET`, recv and the ordinary `write` syscall |
| `std/src/rt.rs` | the child handshake-write assertion, fatal stderr and abort |

The original qualifier verifies every standard-library identity against the
actual fixed toolchain. The original Runtime files are copied unchanged into an
isolated crate; all nine original tests run with their original code and limits.
The retained Cargo package versions, sources and checksums remain identical;
the isolated dependency graph can remove unused optional edges. No required
dependency edge or enabled helper API is replaced by a stub.

The normal build uses `CurrentServiceCompiler`, the full physically checked
fixed-6056 cold receipt, all four staged HIA modules and byte-exact author
regeneration. It preserves the original compiler operation and cold budgets.
Production and observed carriers are separate objects. The production object
does not export the test observation API.

## Lifetime and evidence terms

The owner records its absolute operation deadline before cloning the installed
image descriptor. Neither an effect retry nor a resumed caller creates another
operation deadline. The independent three-second cleanup limit controls when
the caller receives an incomplete-cleanup reply; it never releases an unreaped
original child. Each explicit shutdown invocation has its own original
three-second freeze/drain deadline.

`confirmed` in the private result is one only for confirmed non-execution or
confirmed completion. A registration finishes with uncertainty when the original
worker's completion cannot confirm custody. A reply already delivered after the
cleanup limit stays unchanged while the actual original owner continues.

The branch table uses these evidence names:

| Evidence | Meaning |
| --- | --- |
| Original9 | Complete original source and nine original tests, unchanged |
| Production | Real sealed ELF, kernel child, pipe, descriptor and OS-thread tests in `qualify_helper_process.py` |
| Observed | The same carrier with bounded test interception of the named effect; physical children remain real |
| Spawn | `qualify_helper_process_spawn.py`: unchanged complete original module versus the production HIA carrier in separate ordinary-user processes |
| Raw | Guarded direct HIA calls, including malformed and short frames; these are protocol controls, not physical execution claims |
| Source | Direct correspondence to the pinned complete original method or fixed std function; no additional execution coverage is claimed |

## Complete method and syscall branch correspondence

The table groups ordinary errno values only when the original method applies the
same `io::Error` branch to all of them. Special treatment of EINTR, EAGAIN,
ECHILD, ESRCH, zero writes, short reads and worker unwind is listed separately.

| Original branch | Native owner state / effect | Error, registration and custody outcome | Evidence |
| --- | --- | --- | --- |
| `start_in`: frame/stdout/stderr bound or zero timeout | entry validation | Original limits diagnostic; no clone, admission or child | Production four refusal cases; Raw |
| `Instant::checked_add`: overflow | phase 1 | Original deadline-overflow diagnostic; no clone or admission | Source; u64 checked arithmetic |
| image clone success/error, including EINTR | phase 2 / DUPFD | One `F_DUPFD_CLOEXEC`; error is immediate, no registry id | Observed `dup-EINTR-no-retry-no-child`; Source |
| closed registry | registry op 0; phase 3 | Original admission-closed diagnostic after the original clone boundary | Production post-freeze refusal; Raw |
| identity increment overflow | registry op 0 | Original identity-exhausted diagnostic; no id wrap or insertion | Source |
| actual thread creation success/error | phase 4 / THREAD | Actual independent OS thread; creation error removes its registration without uncertainty | Production sixteen owners; Source |
| caller poll pending/ready and caller drop | carrier references, CANCEL effect | Dropping delivery only stores cancellation; the worker keeps the original process and registration | Original9; Production caller-drop cases |
| worker starts cancelled or already expired | phases 5–6 | Cancellation wins over deadline; original Interrupted/TimedOut text; confirmed non-execution | Source; Production timeout/cancel |
| `F_GET_SEALS` error, EINTR or missing seal | phase 7 | Original fully-sealed diagnostic; no retry and no child | Production unsealed refusal; Observed get-seals EINTR |
| stdin memfd creation success/error | phase 8 / MEMFD | Same flags and owned descriptor; error remains confirmed non-execution | Production actual sealed stdin; Source |
| stdin `write_all`: partial progress, EINTR, zero, ordinary error | phase 9 / WRITE | Progress advances only on actual bytes; EINTR repeats remaining bytes; zero is WriteZero; ordinary error preserves errno | Original9; original WriteZero probe; Source |
| stdin mode: success, EINTR, ordinary error | phase 10 / MODE | EINTR retries `fchmod`; other errors close owned preparation descriptors | Observed mode/null EINTR; Source |
| `F_ADD_SEALS`: success or error including EINTR | phase 11 / FCNTL | No EINTR retry; exact original errno result | Observed add-seals EINTR; Source |
| rewind: success or error including EINTR | phase 12 / LSEEK | No EINTR retry; input starts at offset zero only on success | Original9 old-EOF control; Production binary input; Observed seek EINTR |
| second stopped check before spawn | phases 14–15 | Same original deadline and cancellation identity; no restart after preparation | Observed unchanged deadline; Source |
| stdin happens to occupy fd 0, 1 or 2 | phase 16 / DUPFD | Original extra clone above stdio; error stays in preparation | Source |
| stdout or stderr pipe success/error including EINTR | phases 17–18 / PIPE | Actual CLOEXEC pipe; no EINTR retry; prior descriptors close | Production actual two streams; Observed pipe EINTR |
| stderr `None`: null open success, EINTR, other error | phase 19 / NULL | `open(O_WRONLY\|O_CLOEXEC)`; EINTR retry; stderr remains discarded | Production stderr-none/zero distinction; Observed mode/null EINTR |
| handshake socketpair success/error | phase 20 / SOCKETPAIR | Actual AF_UNIX SOCK_SEQPACKET with CLOEXEC; no retry | Spawn exact socketpair trace; Source |
| fork failure or one successful child | phase 21 / FORK | Failure is confirmed preparation error; successful fork retains that child id | Spawn exactly one physical fork per case; Source |
| parent and child close their unused ends | phases 22–24, 500 and final resources | Close errors are ignored as in original descriptor destruction; no close retry | Production descriptor restoration; Source |
| child stdin/stdout/stderr dup2: success, EINTR, other error | phases 501–503 | EINTR repeats the same dup2; other error goes to the original failure packet | Source |
| child setpgid failure | phase 504 | Raw errno packet before collect; parent waits the original child | Source |
| child SIGPIPE reset success/error | phase 505 | Default disposition; inherited signal mask remains intact | Spawn parent-mask and actual child-mask/disposition observations; Source |
| both parent-PID checks and PDEATHSIG | phases 506–508 | Same order; changed parent gives ECHILD; prctl failure preserves errno | Source |
| absolute descriptor exec success/error | phase 509 / EXEC | Explicit empty environment and original descriptor path; success closes CLOEXEC handshake | Production retained-image ELF; Source |
| ENOEXEC shell fallback | phase 510 / EXEC | Original `/bin/sh`, descriptor pathname and empty environment | Source: one absolute program with no added arguments |
| child failure packet write succeeds (including a controlled zero/short write) | phase 511 / SEND | Ordinary `write`, no MSG_NOSIGNAL; success proceeds to `_exit(1)` | Spawn baseline, write-zero and write-short |
| child failure packet write returns EINTR/other error | phase 513 / WRITE, then ABORT | Original fatal stderr, then SIGABRT; no handshake-write retry | Spawn write-eintr and write-eio |
| child packet write returns EPIPE with either inherited mask | phase 513, then ABORT | Original ordinary write, returned EPIPE, fatal stderr and abort; the actual SOCK_SEQPACKET shutdown control does not itself establish SIGPIPE termination | Spawn write-pipe and write-pipe-blocked |
| actual SIGPIPE delivered to the child with mask unblocked | actual kernel signal | Original default disposition terminates that child; parent follows original EOF/collection | Spawn write-signal, actual same-child/same-thread signal and wait status 13 |
| actual SIGPIPE delivered to the child with mask blocked | phase 513, then ABORT | Mask remains inherited; pending SIGPIPE does not terminate it; subsequent original EPIPE takes fatal stderr/abort | Spawn write-signal-blocked, actual mask/disposition and wait status 134 |
| fatal stderr `write_all`: partial/EINTR/error/zero | phase 513 / WRITE | Partial progress and EINTR follow original write-all; printing failure is ignored before abort | Source; Spawn exact fatal stderr |
| parent handshake EOF | phase 25 | Original successful spawn transition, even if child later exits or is signalled | Production; Spawn write-zero/abort/SIGPIPE |
| parent handshake EINTR | phase 25 / RECV | Same read repeated, no new operation deadline | Spawn recv-eintr |
| valid 8-byte failure packet | phases 25–26 / WAITPID | Original errno returned only after original-child wait succeeds | Spawn baseline; no external cleanup |
| failure-packet wait EINTR | phase 26 | Same original-child blocking wait repeated | Spawn wait-eintr |
| failure-packet wait ECHILD | phase 26 | Original worker-unwind public owner-ended diagnostic; uncertainty retained, no numeric group signal | Spawn actual foreign reap followed by real ECHILD |
| handshake read error or short read | phase 30 / WAITPID | Original wait-before-unwind; public owner-ended and registry uncertainty, without collect's group-stop/cleanup deadline | Spawn recv-eio, recv-short, write-short |
| malformed private packet footer | guarded phase 25 → 30 | Outside the admitted producer's constant-NOEX packet contract. The original assertion is before wait; native guard retains the original child through wait before the same uncertain diagnostic. No exact off-contract scheduling equivalence is claimed | Source; explicit private-contract boundary |
| collect nonblocking get/set flags error | phases 100–103 / FCNTL | Original capture error enters group retirement; it is not a preparation error | Source |
| collect stopped check | phases 104–105 | Cancel first, then same operation deadline | Production timeouts/caller drops; Source |
| both EOF, child not exited / exited | phase 106 / WAITID | WNOWAIT observes the unreaped original child; group stop precedes successful reap | Production EOF/closed-pipe timeout; Original9 |
| WNOWAIT EINTR, ordinary error or ECHILD | phases 106/200 | EINTR retry; error propagates; ECHILD marks lost custody and forbids subsequent numeric signal | Observed actual foreign reap; Source |
| group kill success or ESRCH | phase 201 | Stop succeeds; original wait still required | Production actual group stop; Source |
| group kill other error | phase 201 | Preserve stop error; retain original owner and retry only in cleanup | Source |
| try-wait none, exited, EINTR, ordinary error or ECHILD | phases 108/306 | None retains owner; exited records actual status; EINTR repeats; ECHILD marks lost; other errors cannot justify retirement | Production; Observed retained-cleanup and foreign-reap; Source |
| poll timeout, readiness, EINTR or other error | phases 110–111 | Original min(remaining,20ms), at least 1ms; EINTR returns to stopped check; other error enters cleanup | Production both streams and deadlines; Source |
| read EOF, data, EINTR or EAGAIN | phase 112 | EOF marks only that stream; readiness errors consume no bytes; next stream is still considered | Production binary and empty output; Observed transient-read errors |
| read exceeds remaining bound | phase 112 | Original byte-bound diagnostic before buffer allocation | Production exact/one-over/endless cases |
| read ordinary error | phase 112 | Preserve errno and enter original cleanup flow | Source |
| fallible output reservation failure | phase 113 | Original allocator-error diagnostic; original group/child retained through cleanup | Original allocation probe; Observed reserve failure |
| successful reservation and append | phases 113–114 | Original growth calculation and exact read bytes; no allocation beyond limit | Production maximum input/stdout/stderr and binary bytes |
| first cleanup stop loses child | stop return 303 | Preserve original stop/lost error; registration becomes uncertain | Observed actual foreign reap; Source |
| later cleanup stop loses child | stop return 305 | Original child-custody-lost diagnostic; uncertainty retained | Source |
| cleanup wait succeeds after signal error | phase 306 | Original capture error delivered; confirmation follows actual final signal outcome | Source |
| cleanup limit expires before actual reap | phases 307–309 | Deliver one incomplete-cleanup reply; retain owner and registry until actual reap/loss | Observed retained-cleanup, real zombie and unchanged delivered reply |
| cleanup sleep EINTR | phase 309 | Resume remaining sleep; no new cleanup or operation deadline | Source |
| registry finish / repeated freeze | registry ops 1/2 | Remove actual id once; uncertainty is sticky; freeze closes admission and requests cancellation | Raw sixteen ids/growth/duplicate finish; Production freeze |
| shutdown empty clean/uncertain registry | phase 603 | Original success or original-child-custody-lost error | Spawn clean/uncertain cases; Production |
| shutdown still-active at three seconds | phases 604–605 | Original incomplete-owner error; does not retire owner | Observed retained-cleanup shutdown |
| malformed/short private frame or effect acknowledgement | entry guards | Reject before effects; short delivery never consumes/replays result or writes a prefix | Raw; Production delivery checks |

Valid descriptor, pointer, clock, effect-sequence and owner-capability invariants
are part of the private carrier contract. Corrupted pointers, forged child ids,
invalid HIA return words, platform allocation aborts and poisoned host internals
are not represented as successful Linux syscall observations. A broken admitted
ABI cannot turn a retained live owner into a successful cleanup result.

## Reproduction

Run the normal builder with the complete fixed compiler checkout and complete
cold receipt, then run original, production and observed qualification. The
spawn comparison consumes the freshly produced original qualification and runs
each side in its own ordinary-user process with the same selected parent signal
mask. It records the actual child mask/disposition, socketpair, single fork,
handshake and wait syscalls. No CI marker or privileged test process is needed.

The v2 construction requires exactly all eight regenerated HIA/composition
files. Before any executable mapping, the consumer binds the complete 32-source
construction set, compiler admission, all four manifests and their copied HIA
sources and images, and both carrier libraries. It executes the complete
original `load_images` function, its `LOADER_PIN` assignment, the original
`sha` and `native_call` functions and the complete `Guarded` class as uniquely
selected top-level items. Both complete source files
and the exact selected texts are recorded; unrelated qualification modules are
not imported. Every consumed byte is reread at completion.

The original Rust oracle records and rechecks its runtime Cargo inputs, derived
manifest and lock, complete copied methods/tests, eight standard-library
sources, executable, and captured build/test transcripts. Cargo and rustc are
the actual fixed toolchain executables, identified by absolute path and bytes.
The qualification constrains compiler, wrapper, target and flag selectors and
refuses ambient profile overrides or Cargo configuration sections that could
replace the declared compile domain. The spawn comparison additionally binds
the preceding original report, both copied Cargo files, all copied Rust files,
the interposer, each original/native transcript and each syscall trace. These
are new qualification executions; earlier reports are not relabelled as having
performed these new input checks.

Each physical native fixture also retains its assembly, object, complete
assembler/linker records and logs, the exact bytes passed to the sealed image
descriptor, the descriptor's terminal bytes/seals, and the final PID receipt or
its verified absence. The deliberate installed-path replacement case preserves
both its original admitted ELF and the exact expected replacement bytes; the
terminal check does not undo or invalidate that existing test.

```sh
python -I -B tests/hia_native/public_process_observation/build_helper_process.py \
  --runtime "$RUNTIME" --hepta "$HEPTA6056" --cold "$COLD" --output "$BUILD"
python -I -B tests/hia_native/public_process_observation/qualify_helper_process.py \
  --mode original --runtime "$RUNTIME" --output "$ORIGINAL"
python -I -B tests/hia_native/public_process_observation/qualify_helper_process.py \
  --mode native --carrier production --runtime "$RUNTIME" --build "$BUILD" --output "$PRODUCTION"
python -I -B tests/hia_native/public_process_observation/qualify_helper_process.py \
  --mode native --carrier observed --runtime "$RUNTIME" --build "$BUILD" --output "$OBSERVED"
python -I -B tests/hia_native/public_process_observation/qualify_helper_process_spawn.py \
  --runtime "$RUNTIME" --build "$BUILD" --original-qualification "$ORIGINAL" --output "$SPAWN"
```

Each output path is fresh. Reports retain source, library and construction
identities, original transcripts and test traces. Counts from production,
observed and raw protocol domains must not be summed as independent public
coverage. Original failures and earlier construction records remain external
evidence; they are not additional shipped process versions.
