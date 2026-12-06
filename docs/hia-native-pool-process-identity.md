# Native pool process identity

This component implements the complete fixed Linux `process_identity` function
from `ssh_observation_pool.rs`. Its HIA continuation preserves the order
`stat` read → UTF-8 and birth parsing → executable metadata → directory UID →
raw `cmdline` read. The mechanical carrier owns the corresponding file
descriptors and guarded memory. It calls the existing generic metadata owner
with the same process-wide availability anchor.

## Source authority

The complete original pool file is 57,578 bytes with SHA-256
`6449eacab5a3a1c74fa9ba52b665e9b5a91ac32b2692cd1f215e928321bde14a`.
The original `ProcessIdentity` structure and entire function are extracted by
unique whole-source boundaries. They remain byte-for-byte unchanged in the
Rust oracle. The oracle uses normal Rust 1.95.0, commit
`59807616e1fa2540724bfbac14d7976d7e4a3860`, the original Runtime Cargo lock,
an independently derived crate lock, actual Cargo metadata, and complete
standard-library and registry-package source binding.

The fixed `std::fs::read`, `read_to_string`, and `default_read_to_end` source
determines the two file-read loops. Both real metadata hints, fallible initial
reservation, the 32-byte probe, exact-fit probing, short-read handling, growth
arithmetic, and EINTR behavior are retained. There is no fixed 4 KiB or 64 KiB
limit on stat text or argv. The original last `)` delimiter, ASCII whitespace
set, nineteenth following token, unsigned integer parser, and complete error
texts remain part of the HIA policy.

The new HIA source is normally authored and compiled through the complete
fixed 6056 compiler/cold admission. The generated source is 92,913 bytes,
SHA-256 `a2d420405049eca835377921db4b8560eb4386bb45c8fe1d121046b52e6dc729`.
Its actual image is 104,254 bytes,
SHA-256 `72c2010438c355bf21c95f70dea1ca0731de18fca7df0a4f29ef8da70fe118b9`.
The metadata and errno HIA sources are unchanged existing components.

The production C is 10,484 bytes,
SHA-256 `6cc45908bbb5bd4700272acc7409017db734f41005f190b92125a7c4d8be1ed8`.
The admitted compiler generated its complete assembly twice with identical
bytes: 19,405 bytes,
SHA-256 `6944394fd116364486fb54312df2c6f5b999f1c1a70cca4895dd5f24b44a6cbc`.
The standalone production ELF has only one allocated AX `.text` section,
5,755 bytes, and no interpreter, dynamic dependencies, relocations, writable
static storage, or TLS. The complete generated AT&T assembly is preserved;
an Intel-syntax caller must explicitly switch syntax around that entire TU.

## Private ABI and lifetime

`runtime_pool_process_identity_native(images, anchor, pid, result)` is a
synchronous private capability call. The image tuple is exactly
`identity, metadata, error_text`. `pid` must fit the original unsigned 32-bit
domain. The caller provides an all-zero `pool_native_result` and a valid,
already-initialized shared metadata anchor. The call never initializes or
resets the anchor. It does not accept a caller-supplied filesystem root,
expected process identity, or file descriptor.

Every image return is checked at its full 64-bit width. A successful transport
return of zero transfers one read-only owned result allocation. The HIA
logical return is 128, independently of the full result extent. The result
begins with `HPOIR001` and contains these little-endian u64 words:

| Byte offset | Meaning |
| --- | --- |
| 0 | Magic `HPOIR001` |
| 8 | Outcome: 0 observed identity, 1 original semantic error |
| 16 | Error class, zero on success |
| 24 | Positive raw errno for an I/O error, otherwise zero |
| 32 | Birth value |
| 40 | UID, restricted to u32 |
| 48 | Executable device |
| 56 | Executable inode |
| 64 | Raw argv byte length |
| 72 | Diagnostic byte length |
| 80–127 | Six reserved zero words |
| 128 onward | Raw argv bytes, then diagnostic bytes |

Error classes are I/O (1), invalid UTF-8 (2), missing stat delimiter (3),
missing birth field (4), empty integer (5), invalid digit (6), overflow (7),
and fallible allocation (8). On semantic failure, identity fields and the
argv length are zero. These private classes describe the original observed
result; they do not claim to return a Rust `anyhow::Error` object.

All opened descriptors belong to this invocation. The FD token is `fd + 1`,
so real FD 0 is valid. Ownership is cleared before close; close EINTR is not
retried. Every owned file is closed before a semantic result or a private
resource/protocol return. The transferred result must be freed exactly once
through `runtime_pool_process_identity_result_free_native`. Images and the
shared anchor remain borrowed for the complete synchronous invocation.

Mechanical allocation/protocol failures remain separate private returns.
In particular, exhaustion of an infallible probe-buffer extension is not
claimed to reproduce the original process allocator abort, and cannot be
relabeled as an original Rust diagnostic or a successfully observed identity.

## Actual qualification domains

These counts describe separate gates and are not an additive count of unique
scenarios.

| Gate | Actual scope |
| --- | --- |
| `identity-behavior-v2` | 71 scenarios; 147 full, type-sensitive original Rust/native comparisons; 22 raw controls |
| `identity-syscall-controls-v2` | 27 scenarios; 51 full original Rust/native result and syscall-sequence comparisons; 55 frame/action controls |

The first gate uses three independently owned live processes, missing PID 0
and maximum-u32 observations, and 66 real file fixtures. The actual `/proc`
process cases exercise production, observed, and forced metadata fallback
carriers. File fixtures use an explicitly private projection of the complete
original function: only the function name and `/proc/{pid}` literal change.
The observed native build changes the same six root bytes at its test hook.
No such hook or alternate root exists in the production carrier. Non-UTF-8
argv bytes, empty arguments, large argv, malformed stat text, integer and
whitespace boundaries, symlinks, missing files, directories, and exact buffer
boundaries are compared. The shared anchor ends in state 1 for ordinary
carriers and remains state 2 for the forced fallback carrier.

The final syscall gate retains all 24 real-process syscall cases from its
first successful version and adds three private error-priority cases. It
compares real open/read/metadata/close requests, actual return values, and
complete diagnostics. EINTR retries, ignored metadata-size failures, short
read requests, raw I/O failures, and FD 0 all execute in owned ordinary-user
child processes. Close faults execute the real successful close before
presenting EINTR. Other errno controls suppress exactly the selected syscall
before its side effects. Read-size controls request smaller real kernel
reads without modifying the executed code or ordinary process memory.
Observers attach only to their own Popen children, verify UID and PPid,
detach before normal process cleanup, and preserve complete transcripts.

The three final private file cases prove that a later read error takes
priority over already-read invalid UTF-8, while a close EINTR or an unavailable
size hint does not replace the original UTF-8 error. They are kept distinct
from the real `/proc` domain. Metadata and action controls retain all FD
cleanup checks, full-width returns, full 224-byte metadata validation,
fallback padding behavior, error zero prefixes, and sequence/shadow checks.

Both gates bind the actual Rust executable, source projection, derived locks,
compiler inputs, HIA manifests and actual RX bytes, carrier libraries,
test sources, fixtures, command streams, and terminal file identities.
Qualification checks and independent data readback are separately recorded in
the publication metadata. No gate time budget was increased.

## Preserved earlier results

The first behavior gate failed at the missing-PID errno transport. The original
errno image returns SHORT for output capacities 512 and 1,024, and succeeds at
4,096. The sole production correction changed the initial errno output
allocation from 512 to 4,096; the complete original and inverse are recorded
in the carrier projection. The old source, construction, failing result, and
actual image diagnostic remain immutable in their original directories.

The first syscall gate's successful 24/48/55 result is retained. It is not
retrospectively labeled as the later 27/51/55 run. A tool-timeout launch for
the later run was reconciled using its original job identity, both systemd
unit domains, exact output/source directories, and same-UID process inventory.
Only after all were proved absent was a new qualified execution started.

## Reproduction and source layout

`pool_process_identity_source_layout.json` is consumed by the existing
`prepare_pool_startup_sources.py --layout ...` data copier. It creates independent
flat input groups with the exact names used by the original qualification
commands. In particular, the FD-0 Rust transport is a different repository
file that is copied to the oracle builder's expected filename only within
the controls group. The original transport remains separate and unchanged.

The layout copier verifies complete bytes, modes, independent inodes, exact
output sets, and terminal source/output identities. Running that copier is
source-data preparation, not evidence that the component gates have run
again under the new repository layout. The exact original commands and roots
are retained in `QUALIFICATION.json`.

## Integration boundary

This is the identity observation component. It has not registered the public
pool slots, switched Runtime's default build, removed an old implementation,
or qualified the whole Runtime or CI. Child creation, pidfd acquisition,
post-spawn proof, the owned-child lock, signal/wait/reap, retained registry
leases, master generations, and pool queue/cancellation remain separate
integration work. This component preserves the original sequential identity
reads; the enclosing owned-child protocol supplies its own required lifetime
and concurrency proof.
