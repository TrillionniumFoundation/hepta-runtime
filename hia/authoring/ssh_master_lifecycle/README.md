# Native HIA Unix master lifecycle components

This directory implements the private socket-root ownership and exact master /
passenger command construction required by the current Unix
`src/mcp/runtime/ssh_direct_master.rs` path. It complements the independently
qualified `ssh_master_control` readiness owner and `ssh_original_group`
retirement owner. It does not change the existing public capture slot or the
frozen direct SSH actor.

## Private socket root

`native/ssh_master_root.hepta` owns canonicalization descriptor lifetime,
original entropy, creation, device/inode identity and nonrecursive cleanup.
The native syscall boundary executes only the effects selected by HIA.

The caller supplies the original process's temporary-directory bytes and
effective UID as private owner inputs. HIA opens that directory with
`O_PATH | O_DIRECTORY | O_CLOEXEC`, checks the actual directory descriptor, and
uses its actual `/proc/self/fd/<fd>` link to obtain the canonical parent. A
Python path resolver is not part of the running implementation. The descriptor
is closed on both success and failure. The native qualification exercises an
actual symlink parent and compares the resulting path with the original
canonical-directory contract.

HIA obtains eight bytes from the kernel `getrandom` operation, preserving any
partial original result and retrying only interrupted entropy reads. It emits
the original `hs-` plus sixteen lowercase hexadecimal digits, appends `/c` for
the control socket and preserves OpenSSH's eighteen-byte publication allowance
within the Linux 108-byte socket address bound. A too-long canonical parent is
rejected before directory creation. An existing randomly selected directory is
an error; it is not adopted, deleted or automatically replaced.

Creation uses mode 0700. The first actual no-follow metadata receipt captures
device/inode identity. The next independently obtained receipt must describe
that exact directory, effective UID and mode 0700 before preparation succeeds.
If the first metadata operation fails, ownership is explicitly
`created but identity unconfirmed`; there is no attempt to remove an unconfirmed
path. A later verification failure initiates the original verified cleanup
path and retains both the primary failure and any cleanup failure.

Removal begins with a fresh verification of the original directory identity.
An absent control entry is allowed. An existing control entry must be a socket
owned by the supplied original effective UID; HIA refuses regular files,
symlinks and other unexpected entries. It then selects unlink of that socket and
rmdir of the original directory. It never recursively removes an unrecognized
publication entry. Permission changes, replacement directories, failed unlink
and nonempty directory errors retain the exact original ownership state.

This root component has the same division of responsibility as `SocketRoot`:
the enclosing master owner must authorize removal only after the original
master is confirmed reaped, or when no master was submitted. A public caller
cannot supply its own path, PID, generation or root capability to this private
interface. Endpoint serialization and process custody are not implemented by
pretending that a root-only byte receipt authenticates a live master.

### Root byte ABI

The native entry needs a 4224-byte output and an 8192-byte private workspace.
Ordinary words are little-endian unsigned 64-bit values. Negative syscall
returns keep their two's-complement bits.

The initialization header is 128 bytes, followed by the original temporary
directory bytes without a NUL terminator:

| Offset | Value |
| --- | --- |
| 0 | `HSMRQ001` |
| 8 | Operation `0` to prepare; `1` to remove a successfully prepared original root |
| 16, 24, 32 | Original nonzero generation, context capability and root capability |
| 40 | Original effective UID |
| 48 | Temporary-directory byte length, from 1 through 4095, only for prepare |
| 56–120 | Reserved zero |

A removal request is exactly 128 bytes, repeats the original identity and UID,
and has zero length. It cannot discard a pending effect, replace the bound root,
remove an identity-unconfirmed directory, or replay a completed removal.

An effect returns `0xffffffdf` and starts with `HSMRE001`: operation at 8,
sequence at 16, syscall arguments at 24 and 32, path payload extent at 40, and
reserved zero at 48 and 56. NUL-terminated path bytes begin at 64.

| Operation | Actual physical effect |
| --- | --- |
| 1 | Open the selected temporary directory with `openat` and fixed O_PATH directory flags |
| 2 | `fstat` of the original canonicalization descriptor |
| 3 | `readlinkat` of that original descriptor's `/proc/self/fd` path, bounded to 4096 bytes |
| 4 | Close the original canonicalization descriptor |
| 5 | Read the remaining original entropy, at most eight bytes, with `getrandom` |
| 6 | Create the selected private root with `mkdirat`, mode 0700 |
| 7 | `newfstatat` of the selected path with `AT_SYMLINK_NOFOLLOW` |
| 8 | `unlinkat` of the verified control socket, flags zero |
| 9 | `unlinkat` of the original root with `AT_REMOVEDIR` |

The receipt is `HSMRA001`, original generation at 8, exact pending sequence and
operation at 16/24, actual return at 32 and actual payload extent at 40. Words
48–120 are zero. Actual payload bytes begin at 128. Successful stat operations
carry exactly 144 Linux x86-64 stat bytes. Every receipt shape is checked before
workspace mutation. Stale generations, sequences, substituted operations and
impossible result extents leave the original pending effect intact.

The result starts with `HSMRR001` and returns its full span:

| Offset | Value |
| --- | --- |
| 8 | Success zero or error one |
| 16, 24, 32, 40 | Original generation, context, root capability and UID |
| 48, 56 | Primary reason and errno |
| 64 | Ownership: 0 not created, 1 created/unconfirmed identity, 2 original identity retained, 3 removed |
| 72, 80 | Original root device and inode |
| 88, 96 | Root and control-socket byte lengths |
| 104, 112 | Cleanup reason and errno, independently retained |
| 120 | Reserved zero |
| 128 onward | Exact root bytes followed by exact socket bytes |

Primary reasons cover canonicalization, publication path bound, entropy,
mkdir, initial identity observation and subsequent identity verification.
Cleanup reasons cover original identity verification, control-path observation,
unexpected control entry, socket unlink and directory removal. The complete
master coordinator must preserve the corresponding original error context
alongside any process or diagnostic cleanup error.

## Exact mux command construction

`native/ssh_master_wire.hepta` renders the complete existing `HSDCMD01` argv,
environment and standard-input transport. It preserves argument boundaries,
all command bytes and arbitrary binary stdin. It does not run a shell or
interpret quoting. The native image emits the same fixed base SSH options and
the current `multiplex_command` options from `src/mcp/runtime/ssh.rs`.

| Property | Master | Passenger |
| --- | --- | --- |
| Argument count, including `ssh` | 27 | 28 |
| Control mode | `ControlMaster=yes` | `ControlMaster=no` |
| Socket | Original `-S` path | Same original `-S` path |
| Final fixed arguments | `-N -n` | `-o ProxyCommand=/usr/bin/false` |
| Request data | Target only; command and stdin must be empty | Target, exact command, exact stdin |
| Descriptor flags | 28: null stdin, null stdout, piped stderr | 7: three pipes |

Both command forms fix `ControlPersist=no`, `ForkAfterAuthentication=no`,
`ClearAllForwardings=yes`, `PermitLocalCommand=no` and `RemoteCommand=none`.
The passenger has no direct-connect fallback when the owned control socket
is missing. Executable resolution, descriptor creation, original process-group
creation and eventual exec remain responsibilities of the native process owner.
This wire component does not claim that passing three pipes to an ordinary
direct actor is equivalent to the current diagnostic-only master.

Its `HSMXQ001` request has a 64-byte header: master flag at 8, target/command/
socket/stdin lengths at 16/24/32/40, encoded environment extent at 48 and entry
count at 56. Payloads follow in that order. Each environment entry is an
eight-byte length, exact bytes and one zero terminator. Target, command, socket
and environment strings reject interior NUL; stdin preserves binary zeros.
The private target comes from the already admitted host configuration.

The `HSMXR001` result returns its full span. Mode is at 8, command-frame extent
at 16, stdin extent at 24, argument count at 32 and descriptor flags at 40.
Offsets 48 and 56 are zero. The complete `HSDCMD01` command frame begins at 64,
followed by the exact stdin bytes. The caller supplies sufficient output
capacity; `0xfffffffe` requests more capacity without a partial successful frame.

## Actual native evidence

Both images were compiled with exact Hepta commit
`d3e2c90173cf733e42b299d0c4274df4b593a12f` and independently pinned B3 generation
`bfd603dd2b40974d2083b567b4295fb3975938da8435dd636514fc197c485de0`.

| Artifact | Bytes | SHA-256 |
| --- | ---: | --- |
| Root HIA source | 60871 | `c971bb08ef8525e04fa1d93f6ab2fb2b55d8549d6cb61364947e43287e10b501` |
| Root native image | 88961 | `465def4ab77425f542fef448bfdf4525a3d3d7b22247a5d4bf64cb78a65e5c14` |
| Static root syscall boundary | 95432 | `18363bd4bc30eccfb1e40634492e3be126c5ad9cfd746f32153c5757ed2928c9` |
| Wire HIA source | 45957 | `9ed1fb5330a46cfa43c09c3eecbb599831b37042416103c3f6c2616ee2f966fa` |
| Wire native image | 53666 | `19957c89c68ddd416270e71eb5140b63211681ab45a918407af89a3ef9c42d80` |

Build and artifacts are retained under
`/home/qq/hia-host-processes-24a982-20261207/master-lifecycle-build-v1`.
The actual root and native wire qualifications ran in durable ai395 job
`1a250520cf0-e37d-17c10`; all child processes exited zero with empty stderr.

The eleven actual filesystem cases cover empty-root retirement, a real Unix
socket, a regular control entry, an unknown publication entry, changed directory
mode, replaced directory identity, a symlink control entry, actual canonical
symlink-parent resolution, publication path bound, missing parent and a real
umask-induced creation-mode failure with a simultaneous cleanup verification
failure. The Python observer owns only explicit test fixtures. HIA selects all
production directory operations; any later fixture recovery is separately
marked. No temporary fixture directory remains after the successful run.

Twenty-one additional controls execute the same root image with explicitly
synthetic receipts. They cover wrong ownership identities, stale effects,
partial/interrupted entropy, an existing-directory collision, zero entropy,
created-but-unconfirmed inode custody, independent primary/cleanup errors,
canonicalization-descriptor closure and failed socket unlink. They do not
claim actual physical effects.

Nineteen wire controls execute the actual image and inspect complete command
frames: both descriptor layouts, exact fixed options, original socket, spaces,
quotes, Unicode, binary stdin, environment boundaries, malformed frames,
oversized socket path, forbidden master command/input and output growth refusal.
No SSH command is executed by the wire qualifier.

Source authoring is reproduced by `author.py --runtime ... --hepta ... --output ...`.
Build with `build.py --runtime ... --compiler ... --bootstrap ... --output ...`.
Each `qualify_*.py` takes `--runtime ... --build ... --output ...` and retains
its complete case report; the root qualifier also keeps actual framed results
and syscall traces.

## Remaining integration

The full master owner still has to compose endpoint setup serialization,
independent master/passenger child registry rows, native process creation,
the qualified readiness and group-retirement components, bounded concurrent
diagnostic drain, entry ownership, final error composition and public async
integration. These components provide concrete native implementations for that
composition. They do not activate an installed service or qualify the complete
current Unix master transport. Those flags remain false in every report.
