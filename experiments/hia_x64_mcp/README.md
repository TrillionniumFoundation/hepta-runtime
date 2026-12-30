# Assemble HIA through a local MCP client

This separate Linux x86-64 stdio process exposes two tools. The agent
chooses the source edit, target mode and export policy. The process never
loads, links or runs the artifact. It has no deployment or slot API.

1. Call `hia_x64_describe` with `{}`. It invokes the pinned `hia-x64 --describe`
   command and returns the CLI's own description, smaller MCP limits and six
   [examples](examples.json). Each example is a complete tool argument object.
2. Pass an example directly to `hia_x64_assemble`, then edit its `source`.
   Use the returned format, source digest, artifact digest and byte count
   to compare alternatives. For larger results keep all other arguments
   fixed and set `offset` to `next_offset` until it is null. Decode
   `bytes_hex`, check offsets and verify the full digest before use.
   Each page reassembles the source. The server stores no artifact handle.

| Mode | Input | Output |
| --- | --- | --- |
| `flat` | Ordinary v8/v9 module, leading three-buffer entry | x86-64 bytes |
| `bounded-flat` | Entry using the explicit HBR1 stack budget and trap effect | x86-64 bytes |
| `elf` | Explicit scalar export declaration or `selfhost_elf` | ELF64 relocatable |
| `exec-wide` | `selfhost_exec` with the three-buffer entry | ELF64 executable with 3 MiB scratch |
| `exports` | No source export line. Supply `exports` and one `max_bytes_per_buffer` | ELF64 relocatable with named SysV entries |
| `v6-elf` | Restricted v6 scalar `target(i32,i32) -> i32` | ELF64 relocatable |

The ordinary entry takes one read buffer and two mutable buffers and returns
a u32. Borrowed byte exports require live caller-owned regions. Numeric
checks alone cannot establish allocation ownership or liveness. No automatic
mode fallback, proof, speed measurement or execution permission is provided.

## Reproduce

Use Rust 1.95.0, Python 3.12 with `jsonschema`, Bash, GNU coreutils and
`/usr/bin/prlimit`. Set these absolute paths in a private local workspace.

- RUNTIME points to the Runtime source with the pinned Cargo.lock. DEPS
  points to its trusted default `cargo build --locked --bin hepta-runtime`
  artifacts under `target/debug/deps`, with matching Cargo fingerprints.
  Replay reuses those libraries and compiles only the standalone server.
- HEPTA points to [Hepta b02a624](https://github.com/TrillionniumFoundation/Hepta/commit/b02a624f1e3d387968b826433644f0ba6c47061b)
  for its qualification client and scan fixture.
- BIN points to the `bin` produced by Hepta's
  `experiments/hia_unified_x64/install.sh`. [files.sha256](files.sha256)
  identifies the exact dispatcher, command manifest and six native HIA
  executables used for this observation.

From this directory run the following commands.

~~~sh
set -eu
umask 077
W=$(mktemp -d)
python3 -IB replay.py --hepta-root "$HEPTA" --runtime-root "$RUNTIME" \
  --bin "$BIN" --deps "$DEPS" --work "$W/run" > "$W/report.json"
diff -u observed.json "$W/report.json"
~~~

An MCP client can launch the absolute command `$W/run/session/server`
without arguments and with an empty environment. [server.rs](server.rs)
uses Rust rmcp 3.9. Python is needed for build and tests only.

## Evidence and limits

[replay.py](replay.py) made 46 JSON-RPC requests through a separate process.
It compared all six discovered examples, a three-page 10,416-byte scan
object and an agent-side source edit with direct CLI bytes. The split-add
object occupies 832 bytes and the single-add version 808. These are
whole-object sizes. The test also checked the 131,072-byte source boundary,
21 protocol errors and seven typed refusals without output artifacts.
[observed.json](observed.json) records the digests and outcomes.

[backend.rs](backend.rs) rechecks the fixed private tool directory before
each request. The dispatcher receives an allowlisted argument vector and
source bytes on stdin. Its Bash implementation uses fixed commands and
temporary files in a private scratch directory. The MCP API accepts no
paths, environment variables or user-supplied command lines.

- One invocation at a time. Input is limited to 131,072 UTF-8 bytes.
  Each artifact is at most 1 MiB. Pages contain at most 4,096 bytes.
- The dispatcher has a 45-second wait limit. Its per-process limits are
  six CPU seconds, 128 MiB virtual memory, 64 file descriptors, 1 MiB per
  regular file and no core dumps. These limits do not bound aggregate
  descendant resources. The Rust server refuses a nonempty scratch directory.
- Use reviewed local tools and an exclusive workspace with no concurrent
  writer. This experiment provides neither process-tree isolation nor
  a production authentication, authorization or audit service.
