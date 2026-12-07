# HIA owned-master control readiness

`native/ssh_master_control.hepta` implements the control readiness decisions
from the current Unix `SocketRoot::verify`, `SocketRoot::control`, `packet`
and `confirm` path in `src/mcp/runtime/ssh_direct_master.rs`. Its source
composition records the exact original inputs. The existing HIA word readers
and writer are imported with inverse AST equality; the new readiness state
machine is authored in `control.pseudo` and executes in the pinned native HIA
compiler's output.

This component borrows an already owned original master and private directory.
It checks directory type, effective UID, mode 0700 and exact device/inode;
waits while the socket is absent or has the original temporary publication
link count of two; requires a private socket with one link; checks the connected
`SO_PEERCRED` UID and exact original master PID; rereads the socket identity;
then sends only the 24-byte HELLO and ALIVE_CHECK exchange. It accepts HELLO
extensions within the original 65536-byte packet limit and verifies the exact
ALIVE type, sequence and original PID. Partial reads and writes, EINTR, EAGAIN,
the caller's absolute deadline and actual original-master termination have
explicit states. The final directory verification precedes readiness.

On completion or error HIA selects closure of its original control descriptor.
A descriptor returned by a successful socket syscall is adopted before a
simultaneously delivered cancellation, stop or deadline can select cleanup.
The code cannot emit an application command, session request, file descriptor
transfer, reconnect fallback, process signal, private-directory removal or
another SSH process.

## Private byte ABI

All ordinary words are little-endian unsigned 64-bit values; negative syscall
returns retain their two's-complement bits. The native entry needs a 256-byte
output and 1024-byte workspace. A fresh control owns a fresh zeroed workspace.
The caller supplies private original-object capabilities, never public JSON
PID, path or ownership fields.

The initialization frame has magic `HSMCQ001` and the following 15 words:

| Offset | Value |
| --- | --- |
| 8 | Operation zero |
| 16 | Nonzero original generation |
| 24, 32 | Original context and master capabilities |
| 40, 48 | Original master PID and effective UID |
| 56, 64 | Original private directory device and inode |
| 72, 80 | Original absolute monotonic deadline seconds and nanoseconds |
| 88, 96 | Directory and control-socket byte lengths |
| 104, 112 | Actual current monotonic seconds and nanoseconds |
| 120 | Reserved zero |

The exact directory and socket bytes follow offset 128, without terminating
NULs. The socket must be the directory plus `/c`, with the original Linux
publication path bound. The already created directory's identity and the
original master are caller-owned inputs; this readiness component does not
create or independently discover those capabilities.

A pending result returns `0xffffffdf` and `HSMCE001`: operation at 8, unique
sequence at 16, syscall arguments at 24, 32 and 48, payload length at 40 and
reserved zero at 56. Path and send payloads begin at 64. Operations are:

| Operation | Physical effect |
| --- | --- |
| 1 | `newfstatat` without following a symlink; exact 144-byte Linux stat reply |
| 2 | Nonblocking, close-on-exec Unix stream socket |
| 3 | Connect the exact selected socket descriptor and path |
| 4 | `SO_ERROR`, four-byte value |
| 5 | `SO_PEERCRED`, twelve-byte original PID/UID/GID |
| 6 | Read at most the selected remaining length, bounded to 8192 bytes |
| 7 | Send the remaining fixed HELLO/ALIVE request with `MSG_NOSIGNAL` |
| 8 | Close the owned control descriptor |
| 10 | Bounded poll or original ten-millisecond publication wait |

The acknowledgement has magic `HSMCA001`, generation at 8, exact pending
sequence at 16, operation at 24, actual return at 32, payload extent at 40,
actual monotonic seconds/nanoseconds at 48/56, and actual cancel, stop and
original-master-finished flags at 64/72/80. Words 88 through 120 are zero.
Actual syscall bytes follow offset 128. Stale sequences, substituted operations,
clock regressions, invalid field sizes and impossible success extents are
refused before the continuation advances. Protocol refusal does not invent a
cleanup acknowledgement; the caller retains its original workspace custody.

Completion returns 128 bytes with `HSMCR001`: status at 8, original generation,
context capability, master capability and PID at 16 through 40, reason and
errno at 48/56, directory and socket device/inode at 64 through 88, admitted
MUX version 4 and ALIVE request 1 at 96/104 on success, and the last issued
sequence at 112. Offset 120 is reserved zero.

| Reason | Meaning |
| --- | --- |
| 0 | Original control readiness confirmed |
| 1–5 | Directory identity, socket type/UID, link count, peer identity, or socket identity changed |
| 6–8 | Packet length, HELLO protocol, or ALIVE identity differs |
| 9–12 | Caller cancelled, owner stopped, original deadline expired, or original master ended |
| 13–15 | OS error, incomplete packet EOF, or zero-length write |

These private reason words still require the complete master owner to retain
the corresponding current Unix error context and any subsequent cleanup error.

## Actual native execution

The image was compiled by exact Hepta commit
`d3e2c90173cf733e42b299d0c4274df4b593a12f`, using the independently pinned B3
generation `bfd603dd2b40974d2083b567b4295fb3975938da8435dd636514fc197c485de0`.
The HIA source contains 24 functions, 341 blocks and 1378 operations, SHA-256
`7900287d9fcf6c5393fb806ef42e30b8de07e20f4720e64b0d8cf161e7526324`.
Its 126454-byte native image is
`4fcfeed0ead8fd96482dca5e4f2518bba3fe9888f3049c7ef05eede4cc09d242`.

`carrier.S` is a static syscall-only test boundary. It executes the HIA-selected
effects and reports actual kernel bytes. It uses an inherited pidfd to observe
the fixture's original master termination; it does not select, create or reap
that master. Its 133280-byte executable is
`abe297b429d0a886242c55dc865373eefa87fdc5e9bb13dd40924268ff989e4a`.

`qualify.py` reuses the retained original-UID private SSH namespace fixture.
Four cases use real authenticated OpenSSH masters with the current master argv:
successful readiness, wrong expected original PID, wrong directory inode,
and wrong directory permissions. Twelve cases use explicitly labelled real
Unix-socket protocol peers to exercise byte-at-a-time packets, a 65536-byte
HELLO, wrong HELLO version and shape, lower/upper packet-length refusals,
wrong ALIVE sequence/PID/size, directory mutation after ALIVE, packet EOF and
the actual absolute deadline. Every application runs the static native
executable; its trace contains exactly one exec, and the HIA owner issues
the actual readiness syscalls. No Python decision replaces a native result.

All sixteen cases passed in ai395 job `1a250278368-e37d-1772a`, which exited
zero with empty stderr. Each fixture process was retired through its original
unreaped group leader before the original wait. All sixteen owned directories
were removed after identity checks. Both temporary private keys were removed;
the real account's SSH configuration hashes and modes remained unchanged.
Those process-creation and retirement actions belong to the **fixture**, and
are not credited as a new native master lifecycle implementation.

The committed `tests/hia_native/ssh_master_control/evidence/ai395-native-v1.json`
has SHA-256 `dbf58f4e0a88a9803527d1114f0e91633c2d100b531f9d49a3a6ce5657acfab5`.
It binds every request/result/trace, the exact original process identities and
fixture retirement receipts. The real SSH and fragmented-peer traces, image
build receipt and original-UID namespace evidence accompany it. Full raw
records remain at
`/home/qq/hia-host-processes-24a982-20261207/master-control-qualify-v1`.

```sh
python3 authoring/ssh_master_control/author.py \
  --runtime . --hepta /path/to/Hepta --output /new/authored-control
python3.14 authoring/ssh_master_control/build.py \
  --runtime . --compiler /path/to/exact-d3e2c901-Hepta \
  --bootstrap /path/to/pinned-bootstrap --output /new/control-build
python3.14 authoring/ssh_master_control/qualify.py \
  --runtime . --build /new/control-build --output /new/control-execution
```

## Remaining current Unix transport work

The endpoint setup registry, private-directory creation, master/slave spawn,
isolated process-group custody and cleanup, concurrent bounded diagnostic
drain, original entry/guard transfer, directory retirement, error-context
composition and public asynchronous integration remain separate obligations.
In particular, no passing readiness report authorizes replacing the current
Unix owned-master transport, installing this test boundary, or deleting the
original runtime. The report keeps these wider qualification flags false.
