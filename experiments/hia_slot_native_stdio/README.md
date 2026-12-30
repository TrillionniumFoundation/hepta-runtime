# Read-only slot status over MCP stdio

[server.rs](server.rs) is a standalone Linux x86-64 experiment. Rust rmcp
3.9 handles newline-delimited JSON-RPC and advertises only the original
`hia_slot_status` catalog entry. It reuses Runtime's
[HIA contract](../../src/mcp/hia_contract.rs) for argument and result validation,
text and structured MCP content, and the response size limit.

The server accepts no command-line options. Each new request runs the fixed
[offline query](../hia_slot_native_query/README.md) in a child with an empty
environment. That binary uses C for stdio, SQLite and ABI dispatch, plus
the six linked HIA programs. The inner one-shot request uses numeric ID 1
and the fixture envelope uses `slot-local`. rmcp preserves each outer
integer or string ID. Python handles building, fixtures and client tests only.

## Replay

Use private local scratch space with Rust 1.95.0 and the
[query prerequisites](../hia_slot_native_query/README.md). Set absolute paths
for RUNTIME, HEPTA and COMMANDS. The recorded inputs were
[Runtime 2c31d98](https://github.com/TrillionniumFoundation/hepta-runtime/commit/2c31d98bb467a19a865d88e1412b015e70b00636),
[Hepta b02a624](https://github.com/TrillionniumFoundation/Hepta/commit/b02a624f1e3d387968b826433644f0ba6c47061b)
and the `direct` directory produced by that query's `native.sh` step. Set
DEPS to the `target/debug/deps` directory of a trusted, clean, default
`cargo build --locked --bin hepta-runtime` build, with Cargo's matching
fingerprints and dep-info. This avoids rebuilding the Runtime dependency
graph. The replay checks selected versions and refuses ambiguous libraries.

From this experiment directory run the following with optional HEPTA_HIA_
selectors cleared.

~~~sh
set -eu
umask 077
W=$(mktemp -d)
python3 -IB replay.py --hepta-root "$HEPTA" --runtime-root "$RUNTIME" \
  --commands "$COMMANDS" --deps "$DEPS" --work "$W/run" > "$W/report.json"
diff -u observed.json "$W/report.json"
~~~

The final C executable digest can vary with the toolchain. The Rust server
embeds that digest and the SHA-256 of the particular checkpointed database.
Database bytes can vary across fixture creations, so the report identifies
the server source and compares the actual canonical replies. An external
MCP client can launch `./server` with cwd `$W/run/session` and an empty
environment. Initialization returns the catalog hash for the arguments.

## Checks and limits

[replay.py](replay.py) rebuilds the native query and runs two stdio clients.
Hepta's MCPStdio client negotiates 2025-03-26, checks exact tool discovery
and compares all four completed envelopes with the prior reference. Raw
pipes negotiate 2025-11-25 and check initialization order, a string ID,
an invalid cursor and recovery after malformed and oversized lines.
[observed.json](observed.json) records the outcomes.

- The server refuses all eleven other HIA tools, shell, configuration and
  unknown tools. Four invalid database rows return typed tool errors.
- A session retains up to 16 keys in memory. Matching retries replay the
  original result. Changed arguments under a bound key cause a conflict.
  A disposable copy checks that withholding the executable permits replay,
  prevents a fresh query and allows recovery after restoration.
- The main session runs with a read-only directory and files. The test
  compares filenames, modes, modification times and full file digests
  before and after. Extra arguments, a WAL file and a different database
  each prevent startup in the disposable copy.
- rmcp discards malformed JSON and lines over 4,096 bytes. Each query
  has a five-second timeout and a 65,536-byte output cap. Only use a
  private directory with no concurrent writer. File checks assume stable
  paths between validation and use.

No deployment, production tool registration, authorization changes, remote
transport, durable journal or live database operation are covered here.
