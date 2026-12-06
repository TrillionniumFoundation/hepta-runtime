# Fixed Linux std HashMap entropy capability

This component implements the Rust 1.95 Linux `hashmap_random_keys` acquisition
domain: a zeroed 16-byte buffer passed to the insecure entropy path. Its HIA
policy owns the backend choice, retry transitions, partial-buffer accounting,
and panic classification. A small freestanding C carrier performs the closed
Linux effects and the original force-Once publication protocol.

This is a private capability. It is not registered as a public Runtime tool and
does not by itself install a thread RNG, a Tokio runtime, or an SSH pool.

## Fixed production tuple

| Item | Bytes | SHA-256 |
|---|---:|---|
| Policy pseudo | 6,081 | `e9b7fe16f577c0ab21c49ff9f22dda650f73467a8b5f02619c1314300ebaa41b` |
| Carrier C, source v5 | 11,313 | `37fd4f450ac526f9624d3ae9fe5753a519ec4e02e5ac2b0726ed5eefd3fe9e9b` |
| Capability header | 2,188 | `0108700e8302febfa669ab24e839c342c0d511c6484c5f89a77e1c787909a786` |
| Normal author | 5,131 | `44ef29f78551d0eb39c629a031fd0f4ce9dcce15eaa64daa331066140038394a` |
| Authored HIA | 39,159 | `44da226dc99b0bbb417786e44ff0708fcb58d486bc3b2a2a3468e18dbb0a9cdf` |
| Actual image | 55,888 | `c8b2710b4de6345704151482e7ad3dad05c5feba21bd9461040f269c359eb01c` |
| Production `.text` | 3,846 | `0d22edab2070435bf1a98a41d1a0755139c82695c56138163fe20d03a48590fb` |

The normal author has 176 blocks and 626 operations. The normal construction
uses the existing complete compiler cold admission. It compiles the carrier
twice with the fixed compiler and compares the entire assembly. The same object
is linked normally at both `0x100000` and `0x200000`; the complete extracted
`.text` bytes and function offsets must agree. The resulting ELF has one
allocated `.text`, no interpreter, dynamic section, unresolved symbols,
relocations, or writable static data. The generated assembly is an entire AT&T
translation unit; an Intel-syntax enclosing assembly must switch syntax around
it rather than rewrite its contents.

## Capability and lifetime

The complete header is authoritative. All three exported functions return a
full `uint64_t`:

```c
uint64_t runtime_pool_std_entropy_anchor_init_native(
    struct pool_std_entropy_anchor *anchor);
uint64_t runtime_pool_std_entropy_anchor_validate_native(
    const struct pool_std_entropy_anchor *anchor);
uint64_t runtime_pool_std_entropy_native(
    pool_std_entropy_image image,
    struct pool_std_entropy_anchor *anchor,
    void *output, uint64_t capacity);
```

The process owner initializes exactly one 64-byte anchor before publishing it
to callers. Its address is stable and its storage outlives all calls. This std
anchor is independent of ring/getrandom's cache. Public requests cannot supply
an anchor address, image pointer, file descriptor, or alternate entropy source.
Concurrent initialization of the anchor itself is outside the contract.

| Offset | Type | Meaning |
|---:|---|---|
| 0 | u64 | Self address |
| 8 | u64 | `HPRSEC01` anchor magic |
| 16 | u32 | Relaxed getrandom-available cell |
| 20 | u32 | Relaxed GRND_INSECURE-available cell |
| 24 | u32 | Original Once state |
| 28 | i32 | Published device FD; `-1` before publication |
| 32 | 32 bytes | Reserved zero bytes |

The successful `/dev/urandom` FD has process lifetime. There is deliberately no
reset, close, or free operation for it. FD 0 is valid. Read failure and protocol
rejection after publication do not close, reopen, or clear the committed FD.
Only a call's unpublished pending FD can be closed by that call's cleanup.
Foreign unwinding or asynchronous thread cancellation through the carrier is
not qualified.

## Preserved behavior

The shared getrandom-available bit is read before the retry loop. The insecure
flag is read again for each getrandom iteration. The first flags value is
`GRND_INSECURE`; its EINVAL disables that flag and retries with `GRND_NONBLOCK`.
EINTR, zero, and partial returns retain the original retry and buffer progression.
EAGAIN from the nonblocking call falls back for that call without disabling
getrandom globally. ENOSYS and EPERM make getrandom unavailable for later calls.
Other errors retain the original panic category.

The fallback uses the original force-Once state domain:
`COMPLETE=0`, `RUNNING=1`, `POISONED=2`, `INCOMPLETE=3`, and `QUEUED=4`.
Initialization errors publish POISONED and wake queued callers; a later caller
may initialize again. A successful FD is transferred from the per-call pending
ledger before the Release exchange to COMPLETE. Cached readers observe
completion with Acquire before reading the FD.

Source v5 uses the complete fixed Linux `futex_wait(None)` primitive: a Relaxed
expected-value check, `FUTEX_WAIT_BITSET_PRIVATE` (137), null timeout and unused
address, and `UINT32_MAX` mask. EINTR retries inside this primitive before the
outer Once Acquire reload. Wake-all is `FUTEX_WAKE_PRIVATE` (129) with `INT_MAX`.
Source v4 instead used `FUTEX_WAIT_PRIVATE` (128); that concrete difference and
its complete two-file inverse are retained in the history proof. The old v4
nonconcurrent PASS is not relabelled as a v5 or concurrent result.

Open uses the fixed read-only CLOEXEC operation and original interrupted-open
retry while holding initialization. The cache is committed before read_exact.
Partial reads advance the buffer, EINTR retries, zero produces the original EOF
panic class, and another error retains its OS error code.

## Response and panic boundary

Successful carrier delivery returns 80. The 80-byte `HPRSER01` response consists
of eight little-endian u64 words followed by all 16 buffer bytes:

| Word | Meaning |
|---:|---|
| 0 | `HPRSER01` |
| 1 | Status: 0 entropy success, 1 panic descriptor |
| 2 | Panic kind: 0 none, 1 literal getrandom panic, 2 `expect` OS error, 3 read_exact EOF, 4 slice range |
| 3 | Original errno, where applicable |
| 4 | Bytes filled before the terminal decision |
| 5 | Fixed requested length 16 |
| 6 | Range start for the slice panic; otherwise zero |
| 7 | Reserved zero |

`INVALID=0xffffffff`, `SHORT=0xfffffffe`, and `RESOURCE=0xfffffffc` leave the
caller's output unchanged. The complete 64-bit image result and terminal frame
are checked before output is copied. A panic descriptor is not a recoverable
Rust `Result`; the eventual owner must preserve the original panic boundary.
Native Rust unwinding, final panic presentation, and generic secure fill are
not supplied by this interface.

## Executed qualification

| Domain | Executed result | Complete report SHA-256 |
|---|---|---|
| Final normal v5 construction | Cold author/image and both production link bases PASS | `372a0416353710d59d3d3b64fc93e18360f65f8fea978f359cc34320a15ebd38` |
| Actual std reference construction | Fixed Rust 1.95 and complete std/tool/linker source closure PASS | `3a447385574e79bcd82785637ee5057a02a355fe3657a5debb95249a8638289a` |
| Final nonconcurrent behavior | 60 cases, 75 result comparisons, 202 ordered dependency events, 116 controls, 3 retirement controls | `f90966b6dbdd0c537d1bb0c73053aec6be4cc8ec20cad8737d0381d8c0eb94ab` |
| Concurrent reference construction | Original std functions unchanged; explicit owned-thread dependency fixture | `9616a1264ec1af95f376270bfad879319b39f689e08ffa133581288a8dabe207` |
| Actual Once contention | 12 cases, 110 typed result pairs, 600 kernel wait records, 286 delivered test signals | `b4146d7b1839aca09822080124fc0f22eb8cd94483c3ea4bc7ae5157b3a9e7d8` |

The original reference calls the actual installed `RandomState::new().hash_one`
in real Rust threads. The test executable supplies explicit, test-only libc
dependency symbols; production has none of those symbols or scripted bytes.
The native success bytes are checked with the separately qualified SipHash/math
image. Its complete fixed construction and qualification receipts are admitted
by the gates. Native panic descriptors are compared with complete original
panic payloads through an explicit test transport using the original OS error
Debug representation. That transport does not qualify a production formatter.

The concurrency gate registers only its own real thread IDs. It holds the
initializer at the test dependency boundary and reads each registered thread's
`/proc/self/task/TID/syscall` record. It requires the actual 137/expected-5/null
timeout/full-mask wait and one common Once address; the native address must be
the actual shared anchor plus 24. Test SIGUSR1 deliveries target only those
registered live threads in the same owned process. Handler counts and subsequent
kernel wait records are retained. There is no ptrace or execution-memory edit.

Each original and native domain independently checks all per-thread outcomes,
which thread received each initialization error, every successful read, one
committed CLOEXEC FD, and all wait rounds. Initialization winners after poisoning
are scheduling dependent, so the comparison was declared before execution as a
strict typed multiset of full panic/hash outcomes. The complete per-thread rows
and syscall lines remain in the evidence. Three cases close stdin immediately
before the final successful initializer is released and prove the cached FD is
actually zero. No further proc-file open occurs before that acquisition.

The original 60-case and additional concurrency gates have distinct receipts.
Normal construction failures involving a jump-table section and linker boundary
symbols, the earlier source versions, and both old and final behavior reports
remain preserved. Data-only archive reads and static reviews are separately
labelled; they do not count as another product execution.

The final concurrent qualification records 3,454 total inputs. The independent
archive review matched complete bytes, original modes, and all seven identity
fields for 136 inputs in the concurrent archive and 537 in the earlier archive.
The remaining 2,781 input records were checked as metadata references; those
external files were not physically read again by that review. The concurrent
reference construction has a separate 2,624-input closure: 55 inputs in the new
archive, nine in the earlier archive, and 2,560 external metadata references.
The original data-readback file is preserved unchanged; its
`external_input_count=3454` field denotes the qualification's total input count,
not the number of external-only inputs. These archive checks remain distinct
from the actual gates' terminal physical input reads.

## Source layout and replay

`prepare_std_entropy_sources.py` reads the adjacent layout JSON and copies the
listed repository bytes into new independent flat groups. It checks complete
size/SHA identities, source metadata before and after copying, and each output.
It neither compiles nor runs a component. The publication's new repository
layout execution field remains false.

The normal author and construction builder accept explicit runtime, Hepta,
cold admission, fixed Rust library, support, and output paths. The reference
builder takes the fixed Rust toolchain and the selected native source group.
The behavior gates deliberately pin their actually executed predecessor reports
in full, including their physical paths and input identities. Their exact replay
arguments are preserved in the durable requests and evidence. A fresh build at
different paths needs a separately recorded predecessor-binding derivation;
changing an old report pin does not extend an old PASS.

This package does not claim a process-wide thread COUNTER, RandomState TLS
ownership, Tokio watch/select integration, global scheduler equivalence,
public SSH pool routes, whole Runtime qualification, or current cloud CI.
