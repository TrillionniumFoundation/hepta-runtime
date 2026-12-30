# Assemble the paired HIA read-buffer scan over MCP

This offline Linux x86-64 service exposes two tools for a restricted HIA
v2 program. It reuses the Runtime Rust dependencies, stdio protocol,
session handling and explicit target checks from the
[multi-target endpoint](../hia_multi_target_mcp/README.md). The tool names
and executable are separate. The scalar endpoint, static inventory,
production registration and user configuration are unchanged.

## Agent workflow

1. Call `hia_mobile_describe` with `{}`. Keep the returned `example.source`
   string, including its trailing LF. The example requests five outputs.
2. Submit the example to `hia_mobile_assemble` or select a nonempty ordered
   subset of its explicit targets. The service has no target inference,
   deployment, linking, device scanning or object execution tool.
3. Compare `source_sha256` with the exact UTF-8 source. Check the requested
   mode, target order, toolchain and emitter digests. Decode each
   `bytes_hex` and check `size` and `sha256`. Each record also binds the
   framed assembler input and the executable text section. Reject any
   response that fails validation.

For example, this client-side transformation requests only mobile objects
while preserving the returned source exactly.

~~~python
request = dict(description["example"], targets=[
    {"target": "aarch64-linux-android"},
    {"target": "arm64-apple-ios16.0"},
])
~~~

The public `both` function takes a read-only byte pointer and a 64-bit
length. The upper half of its 64-bit result reports status. On success the
low 16 bits count the chosen byte and the next 16 count bytes whose two
high bits differ from binary 10. The caller supplies a stable readable
interval, at most 65,535 bytes. No Unicode validity check is implied.

Only the exact Core v9 p1 template is accepted. Edit `newline:u8` to an
unsigned byte `k` and `lf:u64` to `72340172838076673 * k` in canonical
decimal. The default example uses 10. [subset.rs](subset.rs) checks the
entire template and both literals on both routes. The native specialization
also checks the source itself. Clients supply plain source text and the
service adds the selected frame header.

| Target | Explicit `simd` mode | Explicit `ordinary-x86-64` mode |
|---|---|---|
| `x86_64-unknown-linux-gnu` | SSE2 ELF64 | ordinary HIA ELF64 |
| `aarch64-unknown-linux-gnu` | NEON ELF64 | refused |
| `aarch64-linux-android` | NEON ELF64 | refused |
| `arm64-apple-macos13` | NEON Mach-O | refused |
| `arm64-apple-ios16.0` | NEON Mach-O for iOS devices | refused |

For an ordinary Linux x86-64 fallback, issue a **new explicit request**
with exactly the same source. Use this only when Linux x86-64 is the
intended platform. There is no fallback to another architecture.

~~~python
policy = description["fallback"]
retry = dict(description["example"], mode=policy["mode"], targets=policy["targets"])
~~~

This route uses the unchanged `hia-all` HBE1 export with `both` and a
65,535-byte cap. It keeps the same input restriction, independent of
what other programs that assembler might accept. No mode is inferred.
A mixed target list in ordinary mode, a mismatched device claim or an
unsupported source returns no objects. An unavailable toolchain stops
both routes. Optional device fields are caller claims only. The results
confer no authority to run code or contact the named devices.

## Offline build and replay

Use the Runtime root with the Cargo.lock digest pinned by the base replay.
Use Rust 1.95.0 with the clean default `cargo build --locked --bin hepta-runtime`
debug dependencies in `DEPS`, GNU patch, util-linux prlimit and Python
3.12 with jsonschema. `HEPTA` supplies Hepta's MCP client and object readers.
`MOBILE` is the Hepta `experiments/hia_mobile_native` directory containing
`native.hepta` and `scan.hepta`. `ALL` points to the trusted static Linux
x86-64 `hia-all` command. The two assembler identities are pinned in
[files.sha256](files.sha256). The replay compiles `native.hepta` directly
with `hia-all` before building the endpoint.

Run from this directory. If the base endpoint is elsewhere add
`--base "$MULTI"` pointing to `experiments/hia_multi_target_mcp`.

~~~sh
set -eu
umask 077
work=$(mktemp -d)
python3 -IB replay.py --runtime-root "$RUNTIME" --deps "$DEPS" \
  --hepta-root "$HEPTA" --mobile "$MOBILE" --seed "$ALL" \
  --work "$work/build" > "$work/result.json"
diff -u observed.json "$work/result.json"
~~~

The MCP command is `$work/build/session/server` with no arguments. Keep
the complete private session directory and use one trusted client at a
time. The server checks file ownership, modes and assembler digests before
each tool call. Its only child paths are the fixed static assemblers under
`prlimit`. Input is passed through stdin. It has no shell command,
arbitrary file loading or artifact execution route. Resource limits and
digest checks do not replace system isolation.

## Evidence

[replay.py](replay.py) exercises the real stdio service and validates tool
schemas, structured and textual replies. It compares every object against a
fresh direct call using the exact original source and explicit prefix.
[object.rs](object.rs) verifies the needle-dependent machine immediates and
checks all other bytes against a separate zero-needle identity for each
object layout. The replay additionally parses the exported symbol and
text interval independently. The ledger in [observed.json](observed.json)
covers all 256 needles on all five specialized targets and all 256 ordinary
Linux x86-64 results. The recorded run had 594 requests, 522 successful
assembly calls, 1,558 direct object comparisons, 42 typed refusals and 27
protocol errors. This includes repeated requests for recovery and ordering.

The replay rejects unsupported source edits, wrong claims, missing target
selection, mixed fallback, unknown methods and attempted execution options.
It temporarily removes execute permission from the private copy of the
specialized tool, checks that neither route releases output, restores the
permission and repeats both original requests. The original tools are
untouched. This experiment validates transport, admission and byte identity.
Machine behavior, SDK compatibility and deployment are outside its scope.
