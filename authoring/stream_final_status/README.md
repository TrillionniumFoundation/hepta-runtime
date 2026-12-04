# Native control capsule for cooperative streams

This Linux x86-64 capsule reads `stream_handoff_status`,
`stream_handoff_read` and `stream_handoff_list` from the original controller state. The
original broker still owns and transports the stream.
It can also send a bounded write or input-close command to that broker.
The capsule cannot prepare, adopt or signal an application, take stdin
ownership, or change the broker's receipt journal itself.

## Private request and response

The caller lends its already admitted controller state directory as fd 3.
Except for the list frame, stdin starts with an eight-byte magic, a 71-byte lowercase
`stream-<sha256>` session ID, and one NUL byte. Status requests end there
(80 bytes); the archive request includes three more words (104 bytes).
EOF must follow the frame; the variable write extent is described below.

- `HIHSSQ01` is the terminal-only request. It never opens a socket. Exit 3
  means the admitted request exists but no final record was published.
- `HIHSLQ01` prefers the same final record, otherwise requests live status.
  For live status, fd 4 must be the already admitted private session socket
  directory identified by `request.json`. A valid terminal record does not
  need fd 4.
- `HIHARQ01` reads an already finalized archive. The appended little-endian
  u64 words are stream (0 stdout, 1 stderr), byte offset, and requested limit.
  A caller representing an omitted limit sends 16,384; an explicit zero is
  clamped to 1 and larger requests to 16,384. An unfinalized request exits
  3 with no body; fd 4 is never used.
- `HIHALQ01` takes the same archive request but can also read a running
  session. It prefers an admitted final record. Otherwise it reads the
  persisted state, observes the request's application identities in procfs,
  and checks both archive extents. It never connects to the broker or uses fd 4.
- `HIHLIQ01` takes one little-endian u64 limit and no session ID (16 bytes).
  Send 64 for an omitted limit; other values clamp to 1–128. For live
  entries, lend the already admitted **parent** of the session socket
  directories on fd 4. The reader derives each child name with the
  original SHA-256 rule and applies the same status and peer checks.
  A list of only retained final records needs no socket parent.
- `HIHCLQ01` is an 80-byte close-input frame. If the verified final already
  exists, the result is `already_closed` without a connection; otherwise the
  original broker closes only its adopted stdin writer.
- `HIHWRQ01` is the 80-byte session prefix, then two little-endian u64
  lengths (request ID, decoded input), then those two byte strings with
  no terminators. The ID is 8–128 ASCII alphanumeric, underscore or
  hyphen bytes; input may be empty and must be at most 65,536 bytes. The
  capsule computes the SHA-256 and encodes the binary bytes for the broker.
- `HIHWEQ01` uses the same fields, except that the second length is the
  encoded Base64 extent (at most 92,160 bytes) and a third u64 selects the
  approved decode grammar before the ID and Base64. The retained HIA
  codec enforces the 65,536-byte decoded bound. Policy 8 preserves the
  original Desktop CPython 3.12.3 grammar; policy 9 preserves the original
  ROG CPython 3.14.4 grammar. The trusted controller selects policy for
  the deployed original contract, not the public caller or a fallback
  chosen after a failed decode.

The real controller must complete the existing effect audit before
entering an effect frame. A live effect uses the admitted session
directory on fd 4, not the list's socket parent. No caller-supplied path,
operation string or file descriptor data appears on the socket.

The result starts with `HIHSSR01` and three little-endian u64 words: status,
reason, and body size. Exit 0 carries a compact JSON body; exit 2 carries a
diagnostic reason that distinguishes admission refusal from an uncertain
sent effect.
Malformed frame extent, invalid mechanical ABI, or failed stdout delivery
exits 64. Reasons are:

| Reason | Meaning |
| --- | --- |
| 1–4 | Invalid session, unadmitted directory, unknown session, not finalized |
| 5–9 | Unadmitted record, invalid extent, unstable/unreadable record, invalid JSON or session binding, invalid state |
| 10 | Unbound or changed live endpoint or readiness record |
| 11 | Unexpected kernel peer PID or UID |
| 12 | Live transport error or deadline |
| 13 | Empty, oversized, invalid or unbound live response |
| 14–16 | Unknown archive stream, offset outside the archive, unadmitted archive file |
| 17 | Directory enumeration or list snapshot failure |
| 18 | Invalid private write input |
| 19 | Sent effect outcome uncertain, including a broker error reply |
| 20 | Write refused before sending because verified finalization already exists |

HIA validates the session name, private UID/mode and node identities. It
follows only fixed names under the two borrowed directories. It uses the
existing HIA JSON map owner and checks session ownership across
`request.json`, `ready.json`, and the live reply or retained `final.json`.
A live reply must carry the same application identities as the request.
The mechanical carrier can only connect to the fixed `control.sock` relative
to fd 4. HIA checks both kernel credentials before any send and rechecks
state and endpoint identities before returning an answer. Live I/O uses an
eight-second monotonic deadline and the original 128 KiB packet extent.
The capsule never transfers descriptors or directly changes retained data.

On a live failure, the reader can return a terminal result only after a
fresh read and validation of the actual final record. EOF, timeout and a
wire claim of finality cannot themselves establish a terminal result.

Effects also recheck the admitted ready, request and socket identities and
the absence of a final record immediately before sending. A completed
sequence-packet send is never resumed or repeated by the capsule: a lost,
oversized, malformed or changed reply returns an uncertain outcome,
including when a final record appears after send. The write receipt binds
the original request ID, digest, byte length, state and bounded
`bytes_written`; a reused durable intent carries no byte count. The
legacy broker still owns the durable intent, partial-write deadline and
deduplication. Recovery, if performed by the caller, uses the same
request ID and exact input; it is not an implicit second dispatch.

A broker error also leaves the sent effect uncertain: the original broker
can report an exception after a partial write, or after closing stdin but
before its state record is persisted. An error string therefore does not
authorize a fresh request ID or imply that no bytes or EOF reached the
application. A verified final record observed before sending remains a
definite write refusal.

The terminal archive edge only reads `stdout.log` or `stderr.log` in the
bound session. It snapshots the archive inode and extent, uses bounded
positioned reads, and rechecks both its identity and the authoritative
request/final names after reading. Missing archives are empty at cursor
zero; genuine EOF still requires the selected terminal stream flag. The
existing native HIA SHA-256 source computes the chunk digest. Base64,
numbers, EOF, and the original sorted JSON response are rendered in HIA.

Live archives use persisted flags, not the broker's in-memory status
response. For each application, the real UID, four procfs UIDs, boot ID
and two non-zombie start-tick samples must agree before reporting it
alive. An absent state file before the broker starts still means waiting
for the owner. A change to the admitted request, persisted state, or
archive records during observation refuses instead of returning a mixed
snapshot. If a final is published in flight, the reader discards the live
snapshot and starts over with the independently admitted final.

Listing reads only canonical session directories under `stream_handoffs`.
It retains a bounded window of bytewise sorted names and skips absent or
empty request records without consuming the row limit. It returns no list
body on a selected-session error or unstable directory snapshot. Listing
keeps the original twenty-second request budget, eight seconds per status
connection, and 256 KiB result gate including the legacy JSON wire size.

## Build and qualify

Run `author.py --hepta HEPTA --output SOURCES`, compile
`SOURCES/stream_final_status.hepta` using the admitted native compiler as a
`history.v1` callable image, then use `package.py --help` to supply the author
receipt and four image manifests with independently recorded SHA-256 pins:
the status image, existing `serde_json_span.hepta` image, the retained
`binary_codec.hepta` image, and admitted
`examples/hia_bootstrap/sha256.hepta` built as `history.v1` by the same
compiler as the status image. These images and the fixed syscall carrier
form a static ELF. Python is build and qualification tooling only
for the capsule; the independent legacy broker is still Python.

For the original broker and native reader's focused Linux qualification:
`python3 -I -S -B tests/hia_native/stream_status/qualify.py --package PACKAGE
--output SHORT_PRIVATE_NEW_DIR`. This uses real same-UID Unix sockets, procfs,
`strace`, and a fixture application with real child processes. It does not use
the deployed service, the user systemd manager or a provider.

The live and terminal archive qualifier uses the same arguments with
`tests/hia_native/stream_status/qualify_archive.py`.
For listing, use `tests/hia_native/stream_status/qualify_list.py` and keep
the output path short enough for real Unix sockets. Optionally lend the
independently built original Rust MCP and its SHA-256 with `--legacy-mcp`
and `--legacy-sha256`.

`qualify_effect.py` exercises the private native ABI and actual original
broker with an independently pinned original Rust MCP. It uses a short
private output path and runs real pipe backpressure, broker ownership,
lost acknowledgement, deduplication and EOF controls.

This does not register an MCP route or change the existing broker.
Controller fd admission, trusted public Base64 profile selection, audit and route
integration, native prepare and descriptor ownership, and public effect
qualification still need to be completed.
