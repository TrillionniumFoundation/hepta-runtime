# HIA retirement launch-lock owner v1

This Linux x86-64 development component executes the real operating-system
effects of `_retirement_open_lock` and `_retirement_validate_live_lock`.
HIA owns the decision order, lock selection, descriptor lifetime, EINTR retries,
identity checks, source-custody checks and error precedence. The assembly file
dispatches six fixed Linux syscall ABIs and transports their results.

The qualified HIA source is 35,958 bytes, SHA256
`a5783c91c18129c7ffe24aa8e7e83210d2161b6d22f5be0f507e5ed6a5952561`.
Its native policy is 47,948 bytes,
`550b3d6b91c719d7bcdce1c7c7aac31559958007a82b8853bf0b3af7efafa837`.
The linked syscall owner is 58,216 bytes,
`31ea1effa91610fc141555da218a21be0f06596142213db510ab24db9e1de1c0`.

## Actual ownership and effects

Open mode uses the fixed name `launch.lock` relative to the supplied, already
owned job-directory descriptor. It applies `O_NOFOLLOW | O_CLOEXEC |
O_NONBLOCK`; create mode adds `O_RDWR | O_CREAT` with mode `0600`, while
observation mode uses `O_RDONLY`. HIA checks the opened file's regular-file
type, link count, effective uid and exact mode, and compares the directory
entry's device/inode with the opened descriptor. It requests `LOCK_SH | LOCK_NB`
or `LOCK_EX | LOCK_NB`, then rechecks the live directory entry against the
descriptor. Successful open transfers exactly one locked descriptor to its
caller. Successful validation of a borrowed descriptor transfers no ownership
and claims no newly acquired lock.

A failure after open closes only the descriptor opened by this call. A failed
borrowed validation never closes the caller's descriptor. A successful open
or flock is recorded before checking whether the input changed during that
effect. Input changes therefore cannot hide an acquired descriptor or erase
an observed flock. Cleanup is completed before reporting the original failure.

The native component retries interrupted open, fstat and flock calls at their
same phase. It preserves the original path-stat EINTR error. Cleanup close is
never retried. A close error reports disposition 4, retaining both the primary
failure and the cleanup errno. That disposition does not assert whether the
descriptor was already released: both a skipped close with injected errno and
a real successful close followed by an overridden errno were exercised against
the original Python implementation. A caller must not blindly repeat close on
that descriptor number.

## Private ABI

The input, output and workspace must be separately owned, disjoint buffers.
The caller retains ownership of the job-directory and borrowed descriptors
during the operation. The workspace has exactly 1,024 bytes; the assembly ABI
initializes its private state. This component accepts no caller-supplied path.

The input is 64 bytes: the magic `HJLCOP01`, followed by seven little-endian
u64 fields: version 1, mode (0 borrowed validation or 1 open), job-directory
fd, borrowed fd (zero for open), create (0 or 1), exclusive (0 or 1), and zero.
Borrowed validation requires both create and exclusive to be zero. Descriptor
arguments must fit the nonnegative signed 32-bit Linux fd domain.

The 96-byte output contains twelve little-endian u64 words:

| Word | Meaning |
| --- | --- |
| 0 | Requested syscall operation; zero at a terminal result |
| 1 | Result code |
| 2 | Result errno, when applicable |
| 3 | Number of syscall requests issued by HIA, including retries and cleanup |
| 4 | Successful returned fd; otherwise `UINT64_MAX` |
| 5 | Disposition: 0 none, 1 borrowed validation, 2 owned handoff, 3 cleanup succeeded, 4 cleanup effect uncertain |
| 6 | Whether a successful flock was observed during this operation |
| 7 | State phase; 10 at a terminal result |
| 8 | Primary refusal code retained across cleanup |
| 9 | Primary errno retained across cleanup |
| 10 | Cleanup errno |
| 11 | Reserved zero |

Result codes are 0 success, 2 invalid private frame, 3 syscall error, 4 unsafe
initial lock, 5 wrong buffer capacity, 6 invalid private state, 7 invalid
syscall result, 8 changed input and 9 replaced/unsafe live lock. Code 1 is the
internal continuation request handled by the assembly boundary.

## Qualification and provenance

The full original helper is SHA256
`d6f4d550a40675c786fbb5551a60aaa26059e178510dcf5c5b1322b84d06335a`.
`reference_functions.py` retains the canonical ASTs of just the two original
functions; the author verifies that selection against its explicit reference
input. Unrelated retirement tuple updates do not substitute for a changed
selected-function AST.

The local build readmitted copied cold B1/B2/B3 artifacts from Core
`7f157455a5de6775fee9a9decb638f284bc83958`. Their identical compiler bytes are
`b795b6c7113388d6beb58e0e545164ad1cd03cc30ab07a7786b740efe4b9df96`.
The original cold report and its 5,157 nested checks were validated, with an
explicit map from the original report paths to the retrieved artifact copies.
The original reports were not rewritten. This is retained compiler reuse;
neither a new cold replay nor restoration of the original producer's process
or inode custody is claimed. Component compilation retained 10 CPU seconds,
20 wall seconds, and 1 MiB each for output and workspace. The HIA author keeps
the original 128-function, 1,536-block and 8,192-operation limits.

There are two complementary actual-effect qualifications:

* **29 local filesystem comparisons:** exact original outcomes and logical
  API counts, real shared/exclusive competition in a second process, successful
  fd handoff and caller close, preserved borrowed fds, no new fd leak on the
  normal failure paths, and rollback of every private fixture. They cover
  existing and missing files, create/read modes, symlinks, hardlinks, FIFO,
  directory, invalid fds, permissions and replacement before validation.
* **52 kernel-boundary controls on ROG:** 31 comparisons with the original
  Python functions' actual kernel sequence; 16 errno injections across open,
  both fstat/statat observations, flock and cleanup close; six file mutations
  after successful open or flock; four source mutations; eleven frame refusals
  and six capacity refusals. The observer uses `PTRACE_GET_SYSCALL_INFO` and
  explicit owner-entry/return markers. It excludes caller close from the
  owner's trace and distinguishes an empty-path `newfstatat` used as fstat.
  A single 20-second deadline covers each observation and is never reset by
  an EINTR retry.

The ROG task `1a29b7a55ce-d253-7249` completed with exit 0, complete durable
output and no timeout. Its full kernel report is 481,794 bytes, SHA256
`4b5b037bfd57afa285b97d330ad75b6f9d01da6396b547a4695815936d901d1d`.
All 52 observations, raw syscall arguments/results, fd inventories, source and
effect checks are retained in that report. The native owner did not change
between the local and ROG qualifications. The original comparison on ROG used
Python 3.14.10; the local comparison used Python 3.12.16. Current-host C probes
checked the complete stat/uid/mode offsets and syscall numbers.

`prepare_kernel_capsule.py` reproduces the exact uploaded manifest
`2e3d9e938064046e98a4c4656bbad2b3698ec6826ae018036ab434bd7fe2a90b`
from the retained build, basic comparison report and source files. The remote
qualifier rehashes every capsule file before and after execution. The ROG
execution uses the locally compiled bytes; it does not claim to have compiled
them again on ROG.

## Reproduction

Run the build and qualification entry points with isolated, unoptimized Python
(`-I -B`). `build_lock.py` takes explicit author/compiler source roots,
compiler image, producer report and its SHA256, original reference and output.
When the retained report's paths were relocated, also provide the exact
`--retained-artifact-map` and `--retained-artifact-map-sha256`. The original cold
report and compiler limits are still checked.

Run `qualify_lock_basic.py --build BUILD_DIRECTORY --output NEW_DIRECTORY`.
Prepare the kernel capsule with `prepare_kernel_capsule.py --build
BUILD_DIRECTORY --basic BASIC_QUALIFICATION_JSON --reference ORIGINAL_HELPER
--output NEW_CAPSULE`. On the Linux x86-64 observation host, compile and run its
`source/abi_probe.c` into `ABI.json`, then run `source/qualify_lock_kernel.py`
with the explicit `--capsule CAPSULE.json`, `--capsule-sha256` and a fresh
`--output`. Kernel qualification requires permission to trace the qualifier's
own child; a denied ptrace call is a failed qualification, never a skipped
control or a substitute API mock.

## Remaining integration

This supplies a real, qualified lock component. It does not open or create the
job-directory ancestor chain, enumerate the fence namespace, read/write a
fence, fsync publication, produce a retirement response, or register the public
tool. The complete retirement owner and production routing still need to
compose these operations with their source/descriptor ownership boundaries.
Python signal callbacks that raise during a syscall are outside this native
component's qualified ABI. Independent-VM and whole-service qualification are
not claimed here. Public routing, complete retirement ownership, production
qualification and permission to remove the old stack remain false.
