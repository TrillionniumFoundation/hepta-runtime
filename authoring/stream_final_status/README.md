# Native status reader for cooperative streams

This Linux x86-64 capsule reads `stream_handoff_status` from the original
controller state. The original broker still owns and transports the stream.
The capsule cannot prepare, adopt, write to, stop or close an application.

## Private request and response

The caller lends its already admitted controller state directory as fd 3.
Stdin is exactly 80 bytes followed by EOF: an eight-byte magic, a 71-byte
lowercase `stream-<sha256>` session ID, and one NUL byte.

- `HIHSSQ01` is the terminal-only request. It never opens a socket. Exit 3
  means the admitted request exists but no final record was published.
- `HIHSLQ01` prefers the same final record, otherwise requests live status.
  For live status, fd 4 must be the already admitted private session socket
  directory identified by `request.json`. A valid terminal record does not
  need fd 4.

The result starts with `HIHSSR01` and three little-endian u64 words: status,
reason, and body size. Exit 0 carries a compact JSON body; exit 2 is a refusal.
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

HIA validates the session name, private UID/mode and node identities. It
follows only fixed names under the two borrowed directories. It uses the
existing HIA JSON map owner and checks session ownership across
`request.json`, `ready.json`, and the live reply or retained `final.json`.
A live reply must carry the same application identities as the request.
The mechanical carrier can only connect to the fixed `control.sock` relative
to fd 4 and send the original read-only `{"op": "status"}` packet. HIA checks
both kernel credentials before any send and rechecks state and endpoint
identities before returning an answer. Live I/O uses an eight-second
monotonic deadline and the original 128 KiB packet extent. The capsule never
transfers descriptors or changes retained data.

On a live failure, the reader can return a terminal result only after a
fresh read and validation of the actual final record. EOF, timeout and a
wire claim of finality cannot themselves establish a terminal result.

## Build and qualify

Run `author.py --hepta HEPTA --output SOURCES`, compile
`SOURCES/stream_final_status.hepta` using the admitted native compiler as a
`history.v1` callable image, then use `package.py --help` to supply the author
receipt, status image and existing `serde_json_span.hepta` image manifests
with independently recorded SHA-256 pins. The two images and fixed syscall
carrier form a static ELF. Python is build and qualification tooling only
for the capsule; the independent legacy broker is still Python.

For the original broker and native reader's focused Linux qualification:
`python3 -I -S -B tests/hia_native/stream_status/qualify.py --package PACKAGE
--output SHORT_PRIVATE_NEW_DIR`. This uses real same-UID Unix sockets, procfs,
`strace`, and a fixture application with real child processes. It does not use
the deployed service, the user systemd manager or a provider.

This does not register an MCP route or change the existing broker. Controller
fd admission, public status routing, native descriptor ownership, and native
stream read/write/list/prepare/close still need separate qualification.
