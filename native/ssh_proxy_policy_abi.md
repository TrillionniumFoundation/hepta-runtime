# HIA SSH inventory and fd-pass policy

The typed policy turns a trusted, normalized set of candidate addresses into
the original stable usb4 → ethernet → wifi → tailscale order. It also owns
the binary64 attempt and total deadline calculations and classification of
unconsumed SSH identification bytes. It has no I/O, authority lookup or
workspace state. The Linux x86-64 capsule performs socket calls and one Unix
`SCM_RIGHTS` transfer. OpenSSH owns SSH negotiation, host-key checks and
authentication; neither the capsule nor the HIA component relays SSH bytes.

## Wire format

All words are unsigned 64-bit little-endian. IEEE 754 binary64 fields are
carried as their unmodified bits. The borrowed byte ABI has an input span,
an output span and an unused workspace span. Return value is the output byte
count, `0xfffffffe` for insufficient output, or `0xffffffff` for refused input.

| Operation | After eight-byte magic `HSPPRQ01` | Reply words after `HSPPRP01` |
| --- | --- | --- |
| 0, ordered plan | `0, total_seconds, count` then 1–16 endpoint rows | `0, count, total_seconds` then ordered rows |
| 1, start | `1, now, total_seconds` | `status, total_end, remaining` |
| 2, attempt | `2, now, total_end, attempt_seconds` | `status, min(now + attempt_seconds, total_end), remaining` |
| 3, remaining | `3, now, end` | `status, end, remaining` |
| 4, banner peek | `4` then 0–8192 raw peeked bytes | `status, offset_within_peek, identification_length` |

An endpoint row is 136 bytes: five words (tier index 0–3, attempt seconds,
IP family 4 or 6, destination port, flags), then 16-byte destination and
16-byte source fields in network order, then 64 bytes for a NUL-terminated
ASCII interface. Pad IPv4 and interface fields with zeros; an absent source
is all zeros. Flag bits 0–2 mean source present, interface required, and
banner check. Only HIA sets reply bits 3 and 4 to request destination and
source IPv6 scope. Endpoints must be nonspecified and nonmulticast. A scoped
IPv6 address requires a configured interface with the required policy.
Timeouts are 0.05–60 seconds inclusive.

Clock status is 0 for positive remaining time or 1 for expiration (remaining
is then zero). Banner status is 0 for a complete accepted identification,
2 for a partial peek, 3 for EOF, 4 for an unsupported/oversize first SSH
identification, or 5 for no SSH identification in the full 8192-byte peek.
Offsets and lengths are zero on refusal. The accepted length excludes the
newline and all trailing carriage returns. The capsule does not retry another
endpoint once it begins handing off a descriptor. IPv4-mapped IPv6 addresses
retain the original selector's IPv4 unicast and link-local classifications.

## Raw inventory owner

`ssh_proxy_inventory.hepta` admits a complete UTF-8 inventory of at most
262,144 bytes; the Linux capsule reads it directly from a regular file owned
by the effective user or root, without following a symlink or reading a
group/world-writable file. The capsule does not parse JSON or transform the
inventory into another file.

The input is a 96-byte header followed by the exact document bytes. The header
is eight-byte magic `HSINVR01`, three words (operation, port override or
`UINT64_MAX` when absent, peer name length), and a 64-byte peer-name field.
Operation 1 selects the exact peer, applies the defaults and optional port
override, and returns a complete `HSPPRQ01` operation-0 request in inventory
order. The typed policy consumes it independently. Internal qualification
operation 0 ignores the peer and port, and returns `HSINVJ01` and the number of
lexically admitted values. Operation 2 is the capsule's version of operation 1. On a duplicate key it
returns `HSINVE01`, one key-length word and exactly the decoded key bytes.
Ordinary diagnosed rejections return `HSINVE02`, one message-length word
and the decoded error text. Integer resource failures return `HSINVE03`,
one message-length word and a complete newline-terminated stderr line.
None admits a plan. Both planning operations use the same parser. The first
duplicate in an object is diagnosed
on its closing brace, after parsing its nested values, like the original
`object_pairs_hook`. Invalid input in operations 0 and 1, insufficient
capacity and invalid framing publish no result.

Operations 3 and 4 validate CLI arguments before the capsule opens a file.
Operation 3 carries the exact port-argument bytes after the header; it
returns `HSINVA01` and one word giving a port 1–65535 or the range-rejection
sentinel 65536. Malformed integer spellings publish no result. The CLI
numeric grammar uses Unicode 16.0.0 decimal digits, optional ASCII sign,
integer separators, and compatible surrounding whitespace; it uses the
original 4300-digit limit without computing a large integer. Operation 4
takes just the header and returns the same magic with a 0/1 answer for the
inline peer name. Long peer names are rejected without copying into the
64-byte field. This preflight separates argv type errors from range/name
errors and occurs before any file open. Raw file admission checks remain
in effect; a port override does not excuse an invalid configured port.

The parser first checks the whole input for valid UTF-8 before parsing. It then
checks all decoded object keys for duplicates, including escaped
spellings and unselected peer data. It deliberately does not use the generic
Rust-compatible JSON Value projection, which would discard earlier duplicates.
It handles the legacy JSON lexical nonfinite tokens in unselected data, while
selected numeric fields must satisfy their own type/range checks. The
retained decimal primitive provides binary64 rounding; no C float parser is
used. The 13 MiB workspace contains an iterative node arena, decoded string
spans and an equality-checked key table. For `n` values, the raw document
needs at least `2n-1` bytes (value tokens, container closers and separators).
The arena therefore covers the entire declared byte bound without imposing a
separate fixed nesting limit.

A JSON integer token with more than 4300 digits (excluding the sign) fails
even in an unselected value. A selected integer timeout that cannot round to
a finite binary64 value fails at the original field's point in projection.
At the exact midpoint between the largest finite binary64 and 2^1024, it
overflows; the preceding integer is an ordinary out-of-range timeout. A JSON
float literal is not subject to the integer digit limit. The capsule forwards
the HIA resource diagnostic and exits 1, matching the original exception
class and magnitude without emitting a Python traceback or VM-specific advice.
Ordinary inventory refusals still exit 2.

This does not reproduce CPython's platform-dependent C stack exhaustion:
the installed original failed with `RecursionError` on a 64,000-level nested
unselected value that the iterative HIA parser admitted. It still parsed all
of that value and enforced the unchanged 256 KiB file bound. Do not claim
full parity for that resource-dependent legacy refusal.

## Inspection and observation owner

`ssh_proxy_diagnostics.hepta` serializes the plan or attempt records to JSON
with the original field ordering, escaping and finite timeout formatting.
Configuration addresses are formatted from packed bytes in HIA, including
the original IPv6 zero-run and mapped-IPv4 spellings. HIA rounds elapsed
monotonic nanoseconds to milliseconds with three fractional places at most.
The capsule only records timestamps, bound-interface state, socket
addresses/ports, `errno` and a copy of the accepted banner span. The banner
remains on the socket for OpenSSH; it is never consumed by reporting.

The input begins with eight-byte magic `HSPDRQ01`, seven words and 64 bytes of
peer name. The words are mode, plan count, attempt count, one-based selected
attempt (or zero), total timeout bits for show or elapsed nanoseconds for a
report, summary/error kind, and peer-name length. Show (mode 0) appends only
the sorted 136-byte plan rows. Report (mode 1) appends those rows and one
768-byte record per attempted prefix:

| Offset | Record field |
| --- | --- |
| 0–63 | Eight words: elapsed nanoseconds, connected flag, interface-bound flag, errno or zero, failure kind, warning errno, reserved zero, banner length |
| 64–319 | Peeked banner bytes, zero-padded, accepted length at most 253 |
| 320–511 | Two 96-byte observed address records (local, remote), each port/flow/scope/text length and 64 address-text bytes |
| 512–767 | Two NUL-terminated 128-byte system error strings (attempt, interface warning) |

In report mode the summary kind is 1 when the total deadline expired, 0
otherwise. Failure kinds 0–5 denote system errno, closed before banner,
unsupported banner, banner-size limit, socket timeout and banner deadline.
Error mode 2 appends error text, decoded duplicate key, or system errno
text. Its count and attempt words instead hold overflow peer length and
pathname length. The payload is text followed by optional pathname bytes
and optional peer bytes (used only when the inline name cannot hold them).
Kinds 0–2 retain the original 256 KiB text bound: plain text, duplicate key,
or system errno. Kind 3 formats a filesystem errno plus the original
pathname as Python's string representation, using filesystem surrogateescape.
Kinds 4–9 consume no text and identify regular-file, ownership, size,
concurrent-file-change, peer and port-range rejections respectively. Kind 10
renders the HIA inventory diagnostic; a structural error's short message
prefix can extend slightly beyond the admitted bytes. The total payload is
still bounded to 256 KiB plus 1 KiB; an individual argv field is bounded
to 128 KiB. Retained mode 3 renders a standalone invalid integer diagnostic;
the public argv entry below handles the same diagnostic with option precedence.
Mode 4 renders the final stdout-flush diagnostic on stderr. It takes the
OS errno at offset 32 and a class at offset 48 (0 other I/O, 1 broken pipe,
2 nonblocking write would block), followed by 1–128 bytes of OS error text.
Malformed frames and insufficient capacity publish nothing to the output buffer.

### Public CLI argv entry

The diagnostic image accepts `HSPCLQ01` followed by the argument count
(not including argv[0]), then one `(offset, byte length)` pair per argument.
This entry retains the original plain 80-column presentation for existing
callers. `HSPCLQ02` adds two words for observed stdout columns (zero when
unavailable) and stdout TTY (0 or 1). The Linux capsule uses `HSPCLQ03`:
the same fields, plus a word at offset 32 with bits 0 and 1 set for stdout
and stderr descriptors present at startup. Five string pairs precede the
argv pairs in the two terminal frames, in the order `COLUMNS`,
`PYTHON_COLORS`, `NO_COLOR`, `FORCE_COLOR`, `TERM`. Missing settings are
empty strings. Offsets index the full input and the payload contains exactly
the listed strings in order, each with a single terminating NUL. All words
are little endian u64.

The capsule copies argv and environment bytes and reports OS terminal facts.
HIA checks the frame, resolves width and colour policy, classifies options,
converts the port, and handles repetition, conflict and help precedence. The
English `ssh_transport.py` usage and help are rendered in HIA, including
narrow wrapping and the CPython 3.14 ANSI theme, without opening an inventory.
Both help and command errors consult stdout for terminal presentation, even
when the error itself is written to stderr.

The legacy reply is `HSPCLP01` and six words: status (0 parsed, 1 help, 2 command
error), path offset, peer offset, port (same sentinel values as the inventory
owner), mode (0 fd-pass, 1 show, 2 probe), and verbose flag. A successful parse
has only the 56-byte header; help/error add the exact newline-terminated
wire for stdout/stderr. Offsets may start within an argument for `--name=value`.
For `HSPCLQ03`, the `HSPCLP02` reply adds a destination word (0 no output,
1 stdout, 2 stderr) at offset 56 before any text. If stdout is absent help
uses stderr; if stderr is absent a command error sends only usage to stdout.
When both are absent, neither writes. Status does not change.
The workspace needs 24 KiB plus six times the argv payload size and 2 KiB
for text, covering escape expansion without reducing the kernel argv limit.

## Build and scope

To build a source-bound capsule without installing it, invoke the build
driver from this Runtime checkout with its full commit, the pinned Hepta
checkout, and a new private output directory:

```sh
python3.14 -I -S -B scripts/hia_native_ssh_proxy_build.py \
  --runtime-commit "$(git rev-parse HEAD)" --hepta "$hepta" --output "$out"
(cd "$out/artifact" && sha256sum --strict -c SHA256SUMS)
```

The driver compares each consumed Runtime source to the pinned Git blob,
builds the three images with the admitted B3, and checks that all three
hidden ELF entry points contain those exact bytes in read/execute mappings.
It publishes `artifact/{hepta-ssh-fdpass,manifest.json,SHA256SUMS}` together
and retains build logs and compiler receipts under `build/`. SIGINT and
SIGTERM during linking stop the private tool process group and record the
interruption. This Linux build driver requires `/proc` and `waitid(WNOWAIT)`:
it records the tool leader's start time, parent, process group and session,
observes its exit without reaping it, and signals the private group before
reaping the leader. Keeping the leader waitable reserves its PID/PGID even
when a linker descendant outlives it. An unexpected prior reap or identity
change is a build failure and never authorizes a signal to a reused group.
Cancellation is deferred while ownership and the final receipt are retired;
timeouts retain their own classification. The ELF check also rejects any
other `PT_LOAD` mapping that overlaps an executable page, including zero-fill
memory, rather than accepting file bytes that the loader would later replace.
A failure before publication leaves only build evidence;
retry in a fresh output directory. The manifest is a development
fixed-point build receipt, not authorization to
install and not the application, deployment, or Hepta cold qualification.

To stage a transferred capsule at a new private path, use the Runtime commit
and manifest digest from the trusted build receipt, not from the transfer:

```sh
python3.14 -I -S -B scripts/hia_native_ssh_proxy_stage.py \
  --bundle "$received_artifact" --runtime-commit "$expected_commit" \
  --manifest-sha256 "$expected_manifest_sha256" --output "$staged_capsule"
```

Staging verifies the manifest and the exact executable bytes and never
replaces an existing path. This leaves any previously staged capsule
available to roll back to. It neither changes SSH configuration nor
executes the staged file. The mounted bundle's own `SHA256SUMS` is not an
independent identity for this operation.

Exit 0 confirms that the file and destination directory were synced. Exit 1
means staging failed before creating the requested destination; a previous
occupant, if any, remains untouched. Exit 3 means this invocation created
the destination link, but could not confirm durability or finish cleanup.
Do not activate that path or assume it is absent. Retain it for inspection
and rerun staging at a fresh private path with the same trusted pins. The
tool never unlinks a destination that another process could have observed.

With normal signal dispositions, SIGINT and SIGTERM are recorded and
handled at publication checkpoints, exiting 130 and 143 respectively
without a successful staging receipt. Before linking, the helper removes
its scratch files; once linked, it finishes sync and keeps the destination.
The diagnostic says which outcome occurred. If linking succeeded but
cleanup or sync also failed, exit 3 still reports that uncertainty. Only an
exit-0 receipt qualifies a path for the next step; this is not a recovery
guarantee after an uncatchable kill or a crash.

For independent authoring reproduction and standalone-module qualification:
From the Runtime checkout, set `hepta` to the checked-out compiler root
accepted by `scripts/hia_native_build.py` and `out` to a new private directory.
The authoring tool is build-time only; compare its output against tracked HIA
before building. Use the flat image emitted by the admitted builder, not the
standalone module ELFs, when linking the Linux capsule.

```sh
python3.14 -I -S -B authoring/ssh_proxy_policy/author.py --hepta "$hepta" \
  --output "$out/reproduced.hepta"
cmp native/ssh_proxy_policy.hepta "$out/reproduced.hepta"
python3.14 -I -S -B authoring/ssh_proxy_policy/author_inventory.py --hepta "$hepta" \
  --output "$out/reproduced-inventory.hepta"
cmp native/ssh_proxy_inventory.hepta "$out/reproduced-inventory.hepta"
python3.14 -I -S -B authoring/ssh_proxy_policy/author_diagnostics.py --hepta "$hepta" \
  --output "$out/reproduced-diagnostics.hepta"
cmp native/ssh_proxy_diagnostics.hepta "$out/reproduced-diagnostics.hepta"
python3.14 -I -S -B scripts/hia_native_build.py --hepta "$hepta" \
  --build-root "$out/policy" --source native/ssh_proxy_policy.hepta \
  --name ssh-proxy-policy --transport filter
python3.14 -I -S -B scripts/hia_native_build.py --hepta "$hepta" \
  --build-root "$out/inventory" --source native/ssh_proxy_inventory.hepta \
  --name ssh-proxy-inventory --transport filter
python3.14 -I -S -B scripts/hia_native_build.py --hepta "$hepta" \
  --build-root "$out/diagnostics" --source native/ssh_proxy_diagnostics.hepta \
  --name ssh-proxy-diagnostics --transport filter
mkdir "$out/link"
cp "$out/policy/modules/ssh-proxy-policy/module.image.bin" "$out/link/module.image.bin"
cp "$out/inventory/modules/ssh-proxy-inventory/module.image.bin" "$out/link/ssh_proxy_inventory.image.bin"
cp "$out/diagnostics/modules/ssh-proxy-diagnostics/module.image.bin" "$out/link/ssh_proxy_diagnostics.image.bin"
cc -static -std=c17 -O2 -Wall -Wextra -Werror -Wformat=2 \
  -fstack-protector-strong -D_FORTIFY_SOURCE=3 -Wl,-z,noexecstack \
  -Wa,-I,"$out/link" -o "$out/hepta-ssh-fdpass" \
  native/ssh_proxy_fdpass_linux.c native/ssh_proxy_fdpass_linux.S
```

The command is
`hepta-ssh-fdpass --inventory PATH --peer NAME [--port PORT] [--show | --probe] [--verbose]`.
Show admits and sorts the inventory but makes no connections. Probe opens
the selected socket, writes its report on stdout and closes it without an FD
transfer. Default and verbose modes require OpenSSH's Unix fd-pass stdout;
verbose mode and interface warnings write reports on stderr. A successful
fallback without a warning stays quiet by default. The explicit single argument `--native-typed-plan=PATH` retains the private
typed-plan qualification arm without treating public positionals as files.
Help and CLI errors are qualified against the installed Linux CPython 3.14
selector on pipes and real PTYs, including narrow and custom widths and the
ANSI environment precedence. Other locales/themes, interpreter resource
limits and system diagnostics on other platforms are not covered.
For the qualified buffered CLI paths, a sink that rejects output ends the
invocation with status 120, not SIGPIPE or a successful result.
An absent descriptor at startup is distinct from a failed write. Show and
probe can finish with no stdout; their inventory errors use stdout only
when stderr is absent. In fd-pass mode, stderr is never substituted with
the descriptor channel, and a later reused descriptor is not a replacement
for a missing standard stream.
Retry an interrupted inventory or typed-plan open with the same
`O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` flags. Only `EINTR` is retried; the
resulting descriptor still goes through the original file checks.
If Linux interrupts the `getsockopt(SO_ERROR)` call after a nonblocking
connect, retry the observation on the same socket within the original
attempt deadline. A returned socket error or a different syscall error
is still a failed attempt; no read of `SO_ERROR` starts a new dial.
If the attempt deadline is already past when the connected socket reaches
banner checking, report that the banner deadline was exceeded. This differs
from timing out while waiting for an initially silent banner; both use the
same original attempt deadline.
If a diagnostic is required before an FD transfer, a failed write closes
the TCP socket without attempting to send it. A quiet successful handoff
still needs only the Unix channel. An interrupted Linux `sendmsg` is
retried on the same channel because `EINTR` means no message was sent.
Other handoff errors exit 2. No handoff outcome starts a second dial or
sends a second descriptor.

`tests/hia_native/test_ssh_proxy_inventory.py` and `test_ssh_proxy_policy.py`
exercise the actual standalone ELFs with the independent original selector.
`qualify_ssh_proxy_admission.py` compares argument and refusal wires against
the same original and verifies no TCP/fd path is reached. It also verifies
that an interrupted inventory open keeps the no-follow guard and that a
different syscall error is still reported without a retry.
`qualify_ssh_proxy_terminal.py` compares complete Linux stdout and stderr
bytes with the original under terminal geometry and colour controls.
`qualify_ssh_proxy_diagnostics.py` separately compares stdout/stderr and
actual TCP/FD custody for show, probe, quiet and verbose modes. It also
distinguishes an interrupted `SO_ERROR` read from an ordinary I/O failure.
`qualify_ssh_proxy_output_failures.py` compares those outcomes with real
closed pipes, a full nonblocking pipe, `/dev/full`, a disconnected client,
and descriptors closed before launch. It also interrupts the first
`sendmsg` before transfer and checks that only one FD is delivered.
`test_ssh_proxy_build.py` checks the executable mapping boundary and runs the
short owned-process qualifier. Its real children cover success/error with
surviving descendants, SIGINT/SIGTERM, spawn and reap boundaries, and timeout;
changed identities and unexpected reaping must cause refusal without a group
signal. These build-driver checks do not execute the native compiler or claim
application or deployment qualification.
`qualify_ssh_proxy_fdpass.py --raw-native` adds loopback and authenticated
configured original/native/original SSH controls. The public119 qualifier
accepts `--native-inventory-proxy CAPSULE JSON_INVENTORY PEER` and verifies the
actual capsule opens that original JSON path, without a preconverted plan.
Only the Runtime child uses the private argv adapter; the independent
application comparisons use the installed original proxy. In the native proxy
arm, the qualifier briefly delays exec returns under strace and hashes the
files opened via `/proc/PID/exe`. It reconciles the Runtime, launcher and
capsule observations against the successful exec traces and pinned file
identities. This proves the kernel-selected backing files, not the contents
of live mapped memory. Both the raw inventory and the typed plan must be
observed being opened with `O_NOFOLLOW` by the selected capsule.

For approval-pinned qualification, pass `--manifest-sha256` with the
trusted public build's manifest digest. For a native proxy arm, also pass
`--native-custody BUNDLE CAPSULE_MANIFEST_SHA256 INPUT_SHA256` using
independently recorded digests, not checksums from a transferred directory.
This reuses the staging receipt validation for the same Runtime commit and
checks the staged ELF and chosen inventory or plan before any SSH connection.
Unpinned invocations remain local comparisons and record `LOCAL_ONLY`.
The tests retain
the host-key/authentication settings and the separate `--require-direct-ssh`
gate. They do not change deployed configuration, prove other platforms or
exercise a provider call. OpenSSH's own ProxyCommand launcher can still
execute a shell.
