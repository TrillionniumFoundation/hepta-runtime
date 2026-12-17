# Local ELF loader identity follow-up — 2026-12-17

## Scope and retained evidence

This follow-up fixes the local ELF loading boundary in the arithmetic experiment
introduced by commit `4c68a0c961904d57d6d3366e8f9126486b28594e`. It does not
change the HIA arithmetic, the reference arithmetic, the mathematical proof or
any original build/qualification JSON. The original `MANIFEST.json` remains an
immutable description of that original commit, including its original loader.

The recorded 68,264 differential calls continue to belong to their original
source. This follow-up runs harmless loader fixtures, not that arithmetic
qualification. `initial`, `step` and `status` are byte-for-byte unchanged,
as is `eprocess_reference.py`.

The fixed loader is SHA-256 `3510edbb39c348d760fec4172c3fb24f1ca754bb218887dc14b4800921cea4c6`.
The independent regression driver is SHA-256
`81373366183f971a0d294b59f4d352a39e26ae4e1f0d606b9cd3012c1c764faa`.
The original loader is SHA-256
`65755eca104c04d80e6d6a890c779cbf323e8c27dd8488f7bf0d99db8afb6b69`.

## Two observed identity failures

The original loader read and hashed the selected file, then asked `ctypes.CDLL`
to open its pathname again. A deterministic test replaced that private pathname
with a second harmless ELF immediately before `dlopen`. Both files expose the
same three scalar ABI functions and have no constructors or runtime-library
dependencies. The first returns marker 17; the second returns marker 29.

The original wrapper accepted and reported the first ELF's hash, but the actual
native call returned 29. That probe exited 7, and its original report, both ELFs
and compiler observations are retained separately. Each ELF is 13,496 bytes:

| Fixture | SHA-256 |
| --- | --- |
| Marker 17 | `706376f860bee3cf3bd549ff270b8852a0007f9076ee89ea9187d2ec8dc32b7d` |
| Marker 29 | `aabee022724908d4b7a5449383bd590d52e53f677c64a9a2f2db2d3808a2dfa8` |

A first sealed-memfd draft exposed a second real issue. An unrelated loader had
already loaded the first ELF using `/proc/self/fd/3` and then closed fd 3.
The draft allocated fd 3 for the second verified image, but glibc returned the
previously loaded first image under the same loader name. The draft reported
the second hash while the actual call returned 17. This failed probe is also
retained. The two earlier 17-case and 18-case runs are historical draft
observations and do not replace the final results below.

## Fixed byte and loader-name binding

After checking the requested SHA-256, the wrapper copies those exact in-memory
bytes to an anonymous memfd. It handles partial writes, refuses a zero-progress
write, installs WRITE, GROW, SHRINK and SEAL seals, reads the seals back, and
compares the complete sealed snapshot with the authenticated bytes before
calling the loader. A missing facility, incomplete seal, readback mismatch or
loader failure has no source-path fallback.

The loader pathname refers to the held memfd and contains a reversible spelling
of all 256 verified hash bits. Bit 0 is `./`; bit 1 is `/./`. The words start
with different characters and are prefix-free. Every actual path component is
either empty or `.`, so the walk remains in the same procfd directory. No
parent traversal or mutable scratch symlink is introduced. The suffix is the
canonical decimal descriptor number. Strict lowercase 64-digit hashes and
integer descriptors in 0..2^31-1 limit the pathname to 792 ASCII bytes.

Different verified hashes therefore have different loader-name spellings even
if an unrelated earlier loader used a plain procfd name with the same descriptor
number. The final regression forces exactly that descriptor-number reuse and
observes the correct second marker 29 while the retained first function still
returns 17. This is an actual loading check, not only a string comparison.

A process-local lock covers cache lookup, memfd creation, sealing, loading and
cache publication. Equal freshly verified hashes share one retained descriptor
and one library. The original input is hashed again before a cache hit can be
used. Distinct successfully loaded images retain distinct descriptors for the
process lifetime; this also pins their inodes and loader names. Pre-load failure
closes its descriptor. If cache publication fails after successful `dlopen`,
the descriptor stays pinned because reusing that loaded pathname would be
unsafe. Resource exhaustion refuses normally; the wrapper changes no resource
limits. One retained descriptor per distinct loaded image is a deliberate
lifetime cost, including exceptional post-load publication failures.

## Actual final controls

| Environment | Result |
| --- | --- |
| CPython 3.12.16, Linux x86-64, glibc 2.41 | 21 passed, 0 failed, 0 skipped; 8.427 s |
| System CPython 3.13.5, same Linux host | 21 passed, 0 failed, 0 skipped; 3.355 s |

The first interpreter's `fcntl` module lacks the seal constant names. An initial
draft refused before loading; that observation is retained. The final loader
uses the stable Linux x86-64 UAPI values when those Python names are absent,
and still requires successful kernel sealing and readback. The second
interpreter exercises the named-constant path.

The controls cover replacement, same-inode overwrite and unlink after hashing;
actual EPERM refusals for write, grow, shrink and shared writable mapping;
partial/zero writes; seal and readback failures; loader failure; strict hash
admission on cache hits; concurrent same-image initialization; retained raw
function lifetime; failed cache publication; foreign prior procfd-name aliases;
and unsupported platform/libc refusal.

The path control independently decodes 260 digest vectors, observes 260 unique
names, checks 1,157 actual intermediate directory components against the same
device/inode, verifies the final target against its held descriptor, checks the
792-byte extreme, and refuses invalid descriptor/hash encodings. The
prefix-free argument establishes the naming property; the finite vectors are
regressions for its implementation.

Run the independent controls from this directory with an existing C compiler
and a new report filename:

~~~bash
python3 -B test_eprocess_native_loading.py --report /tmp/ndu-loader-controls-new.json
~~~

The driver uses fresh child processes for cases so loader caches cannot leak
between tests. It refuses to overwrite an existing report.

## Trust boundary

The implementation admits Linux x86-64 with glibc and requires usable procfs,
memfd and seals. Actual observations used glibc 2.41. It does not establish a
formal guarantee for every glibc version or an arbitrary host.

The interpreter, this process and the dynamic loader remain trusted. Hostile
in-process code could tamper with loader state or deliberately preload an image
under a forged full hash spelling. Dynamic dependencies, `LD_PRELOAD`,
constructors and native-code sandboxing are outside this identity fix. It also
provides no authenticated episode stream, alpha-slot ledger, model-quality
decision or production deployment.

The kernel semantics and loader-name review used these primary sources:

- [Linux v6.18 seal UAPI](https://github.com/torvalds/linux/blob/v6.18/include/uapi/linux/fcntl.h)
  and [generic fcntl base](https://github.com/torvalds/linux/blob/v6.18/include/uapi/asm-generic/fcntl.h).
- [Linux memfd_create documentation](https://man7.org/linux/man-pages/man2/memfd_create.2.html)
  and [seal operations](https://man7.org/linux/man-pages/man2/F_ADD_SEALS.2const.html).
- [glibc 2.41 loader source](https://github.com/bminor/glibc/blob/glibc-2.41/elf/dl-load.c),
  which checks retained loader names before opening a new requested file.
