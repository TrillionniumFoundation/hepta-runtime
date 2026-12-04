# Native terminal status for cooperative streams

This Linux x86-64 capsule is the read-only terminal branch of
`stream_handoff_status`. It uses the original controller state layout and
accepts completed records written by the existing cooperative stream owner.
It does not invent a terminal status when that owner is still running or when
no final record has been published.

The caller lends the already admitted controller state directory as fd 3.
Stdin is exactly 80 bytes followed by EOF: `HIHSSQ01`, a 71-byte lowercase
`stream-<sha256>` session ID, and one NUL byte. The result starts with
`HIHSSR01` and three little-endian u64 words: status, reason, and body size.
Exit 0 carries the bounded compact JSON body; exit 2 is a refusal; exit 3
means the request is bound but the final record is not present. Malformed frame
extent, invalid mechanical ABI, or failed stdout delivery exits 64.
Reason codes are 1 invalid session, 2 unadmitted directory, 3 unknown session,
4 not finalized, 5 unadmitted record, 6 invalid record extent, 7 unstable or
unreadable record, 8 invalid JSON or session binding, and 9 invalid state.

HIA validates the session name, private UID/mode and node identities. It
follows only the fixed `stream_handoffs/<id>/{request,final}.json` edge, uses the
existing HIA JSON map owner, and checks the top-level session binding of both
records plus the writer's schema and terminal state. Record identity is
rechecked after each read and again before output; the job directory and its
parent are also rechecked. The capsule does not connect to the broker, transfer
descriptors, signal the application, start programs, or change retained data.

## Build

Run `author.py --hepta HEPTA --output SOURCES`, compile
`SOURCES/stream_final_status.hepta` using the admitted native compiler as a
`history.v1` callable image, then use `package.py --help` to supply the author
receipt, status image and existing `serde_json_span.hepta` image manifests
with independently recorded SHA-256 pins. The two images and fixed syscall
carrier form a static ELF. Python scripts are build tooling only.

This does not register an MCP route or change the Python broker. Live status,
stream read/write/list/prepare/close, native descriptor custody and production
activation still need separate qualification. The capsule rejects symlinks,
hardlinked records, and non-private files instead of treating hand-edited
legacy artifacts as broker publications.
