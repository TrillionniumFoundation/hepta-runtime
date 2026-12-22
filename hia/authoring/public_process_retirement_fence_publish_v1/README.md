# HIA immutable retirement-fence publication v1

This Linux x86-64 development component executes the exact publication and
ordered resync statement ranges inside the original `retire_unobserved` owner.
HIA controls exclusive creation, the complete write loop, EINTR retries,
descriptor lifetime, error precedence and the record of observed effects.
`syscall_boundary.S` transports only the fixed openat, write, fsync and close
ABIs. It contains no retirement policy or alternative publication route.

The component has two private operations. **Publish** opens the fixed name
`launch.json` relative to an already owned job-directory descriptor, using
`O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC` and mode `0600`. It writes
all supplied bytes, fsyncs the file, closes its newly opened descriptor once,
then fsyncs the directory. **Resync** fsyncs an already retained fence fd, the
launch-lock fd and the job-directory fd, in that order. Resync never opens,
writes or closes a descriptor.

This is an actual OS-effects component. Its successful result means that the
selected sequence completed. It does **not** claim that the full retirement
operation succeeded, that the path still names the expected inode, or that a
durable management acknowledgement may be returned. The original owner still
requires namespace, live-lock and job-entry validation, canonical fence
readback and equality checks before producing that acknowledgement.

## Original statement binding

The full selected helper is 20,358 bytes, SHA256
`d6f4d550a40675c786fbb5551a60aaa26059e178510dcf5c5b1322b84d06335a`.
`extract_reference.py` reads its AST, checks the original owner/branch shape,
and selects unchanged statement ranges. It adds only function names and
arguments around those statements. The author must reproduce the exact
`reference_functions.py` bytes before generating HIA. No rewritten Python
oracle implements an independently guessed write loop.

The full helper's current management tuple remains `97e1725a…`; its existing
fence domain also retains `ce4abbdb…` and the three older tuples. This component
does not admit queries or construct a retirement record. Those decisions
belong to the separately qualified query/record modules. Its byte argument is
an opaque, caller-owned snapshot with a maximum of 8,192 bytes. Zero bytes are
accepted by this selected primitive because the original selected statement
range also accepts them; the complete record constructor never creates such
an empty canonical retirement record.

## Failure and observed effects

An existing file, symlink, hardlink, directory or FIFO is refused by the
exclusive create. No existing bytes are truncated or replaced. Once open
succeeds, its created-artifact effect is recorded before checking source
custody. Each positive write and successful fsync is also recorded before
that check. A later source change cannot erase an earlier known effect.

A partial file is preserved after a short-write failure, ENOSPC or other
error. This is the original refusal artifact for a late START. The component
never unlinks it, replaces it, replays a workload or interprets it as a
positive retirement receipt. A positive short write advances the captured
buffer cursor and writes the remaining bytes. A zero write is
`RETIREMENT_SHORT_WRITE`; an error ends the selected sequence after closing
the fd owned by this call.

Open, write and fsync retry EINTR at the same phase. The actual CPython
3.14.10 implementation on the kernel qualification host was compared at
those syscall boundaries. The observation deadline remains one 20-second
deadline across all retries. The bridge for a Python signal callback that
raises an exception is not qualified.

Close is never retried. A close error supersedes the primary return error,
while retaining that primary code and errno in separate output fields.
Disposition 4 reports uncertainty: it does not assert that the fd was
released or is still open. Qualification includes both a skipped close with
an injected errno and an actual successful close followed by an overridden
errno. A caller must not repeat close blindly on the historical fd number.
Normal success transfers no new descriptor to the caller; all supplied
directory, retained-fence and lock descriptors stay caller-owned.

## Private ABI

Buffers must be disjoint and individually owned. Descriptors are borrowed
from a caller that has already validated their role and retains ownership
throughout the operation. The workspace has exactly 9,216 bytes and the
output has exactly 128 bytes. The assembly entry initializes private state.
The HIA state machine snapshots the complete input and uses that snapshot
as the source of actual writes.

The request consists of a 64-byte header and 0–8,192 payload bytes. Its first
eight bytes are `HJFPOP01`, followed by seven little-endian u64 fields:
version 1, mode (0 publish or 1 resync), job-directory fd, retained-fence fd,
lock fd, payload length and zero. Publish requires retained/lock fields to
be zero. Resync requires an empty payload. All descriptor arguments must
fit the nonnegative signed 32-bit Linux fd domain.

The output consists of sixteen little-endian u64 words:

| Word | Meaning |
| --- | --- |
| 0 | Requested syscall operation; zero at terminal return |
| 1–2 | Return code and errno |
| 3 | Number of issued syscalls, including retries and cleanup |
| 4 | Historical fd opened by this call, or u64 max; never a success handoff |
| 5 | Own-fd disposition: 0 none, 3 close succeeded, 4 close uncertain |
| 6 | Successful exclusive open observed |
| 7 | Sum of observed positive write results |
| 8 | Successful new-file fsync count |
| 9 | Successful job-directory fsync count |
| 10 | Successful retained-fence fsync count |
| 11 | Successful lock fsync count |
| 12 | Phase; 9 at a populated terminal return |
| 13–14 | Primary refusal code and errno before cleanup |
| 15 | Cleanup/close errno, when observed |

Return codes are 0 selected operation completed, 1 an internal syscall
request, 2 malformed private input, 3 OS error, 4 zero write, 5 invalid
buffer capacity, 6 invalid private state, 7 impossible syscall result and
8 input changed after an effect. Capacity refusals may leave the caller's
output buffer unchanged. A populated output always has word 0 equal to zero
at terminal return. The wrapper loops only on the internal result 1.

## Actual qualification

The local compiler build used the exact Core source projection
`7f157455a5de6775fee9a9decb638f284bc83958` and restored cold B3 image
`b795b6c7113388d6beb58e0e545164ad1cd03cc30ab07a7786b740efe4b9df96`
(628,108 bytes). The original producer receipt and all B1/B2/B3 bytes were
admitted through the explicit retained-artifact map. This is a copied cold
artifact, not a newly performed cold replay or a recreation of the original
producer's process/inode custody.

The resulting HIA source is 36,951 bytes, SHA256
`ac01224c1717a3156241d5a5c162b654e46b27574d833e134b927440f91ada92`.
Its native policy is 49,262 bytes,
`36ee7e3757693df0243d7f21b89ed87728d2a261db3bfb7f35ff746e1aba4fda`.
The linked owner is 62,328 bytes,
`d58fdc8b45588c15360162fea0c6cb7cdcc3b979ad44a52c785b8384940e2a2e`.
The linked ELF has no dynamic runtime dependency, interpreter, text
relocation or relocation table entry. The original compiler limits remain
10 CPU seconds, 20 wall seconds, and 1 MiB output/workspace. The original
128 functions / 1,536 blocks / 8,192 operations limits remain in force.

Local real-filesystem qualification passed all 17 cases against the
unchanged original statements. It includes payload lengths 0, 1, 16, 127,
4,096 and 8,192; existing entry type refusals; actual three-descriptor
resync; invalid descriptor failures; preserved existing bytes and inode;
and before/after fd inventories. Six additional actual two-process races
(three native, three original) admitted exactly one publisher. Every loser
and subsequent publication attempt received EEXIST without changing the
winner's bytes or identity. All private fixtures were rolled back.

The exact local source and native bytes were copied to ROG and qualified
without recompilation of the owner. The host C syscall ABI probe was freshly
compiled. Durable process `rog/1a29b930052-d253-74b2` exited 0 with complete,
durable output. Its Python was 3.14.10 and its host reported Linux
7.0.0-44 / glibc 2.43. The 68-case kernel receipt includes 39 original
kernel sequence comparisons, real reduced-count short writes, partial
write then ENOSPC/zero/EINTR, repeated EINTR, close uncertainty, ten source
mutation controls and nineteen private frame/capacity refusals.

The tracer uses `PTRACE_GET_SYSCALL_INFO` and explicit owner interval
markers. It records actual syscall arguments/results and entry/return fd
inventories. It retains full per-case events, effect counters and source
identities. Report transport and process-exit cleanup are outside that
interval. One 20-second wall deadline covers each observation. The full
626,219-byte kernel receipt has SHA256
`37c5b68d924ece5e44ce70efd847f4b827305159a8731cc52b991e5273dc8797`;
its retrieved chunks were checked against their individual hashes and one
unchanged remote file version.

All 24 `-O`, `-OO`, `PYTHONOPTIMIZE=1` and `PYTHONOPTIMIZE=2` entry refusals
passed for the six author/build/qualification/capsule entry points. They
refused before creating output or reaching a filesystem effect.

## Reproduction and limits

Run `author_publish.py`, `build_publish.py`, `qualify_publish_basic.py`,
`qualify_publish_race.py`, `prepare_kernel_capsule.py` and
`qualify_publish_kernel.py` with isolated, non-bytecode-writing Python
(`-I -B`); their CLI help lists explicit source, compiler, producer and
output arguments. `qualify_entry_refusals.py` checks the original optimized
entry modes. Every output directory must be new. The capsule preparer binds
the compiled artifacts, unchanged original statements and complete kernel
qualification inputs. Full native build, host ABI, original comparisons,
durable owner, capsule, race and entry-refusal receipts are retained here.

The target is Linux x86-64. No independent VM proof of OS effects is claimed.
No public MCP route is registered by this component. Complete query/record
admission, job-directory opening, namespace validation, lock ownership,
fence readback, parent job-entry validation/sync, projection, public routing,
whole-service qualification and old-stack retirement remain separate gates.
The profile therefore keeps `production_qualified`,
`retirement_fence_owner_complete` and `old_stack_removal_allowed` false.
