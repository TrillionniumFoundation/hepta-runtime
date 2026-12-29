# Local MCP tools for HIA diagnostics and repair previews

This optional stdio process uses the same Python MCP SDK as the
[paired assembly experiment](../hia_loop_agent/PAIR.md). It exposes two
tools. The Rust server's twelve Worker tools, catalog and installation
settings remain unchanged.

## Start a private session

Use a trusted Linux x86-64 host with the Hepta dependencies, Python 3.12,
`mcp==1.29.0` and its `jsonschema` dependency. Keep `HEPTA_*` variables
unset. Supply these launcher settings outside the conversation.

| Setting | Required identity |
| --- | --- |
| `ROOT` | A clean Git worktree of [Hepta a3b05d1](https://github.com/TrillionniumFoundation/Hepta/tree/a3b05d17d91020620cb13b0b07c62a414d56752e) |
| `AUTHOR` | Directory containing the unchanged `assist.py`, `bridge.py`, `spelling.hepta` and `author.hepta` from [Hepta 86afad4](https://github.com/TrillionniumFoundation/Hepta/tree/86afad4006d4a233f120e67690049785fcbc42b0/experiments/hia_author_agent) |
| `G3` | Existing compiler generation directory. Its `flat` executable must have SHA-256 `c0741c1214d58e4af2bcb2dbb51027585c329ae61f0689162f8a89982cca20f0`. |

Run from the runtime checkout. The first command runs the SDK trial.
The second is the command for a local MCP client. Use absolute paths in
client configuration.

```sh
D="$PWD/experiments/hia_author_mcp"
"$PYTHON" -IB "$D/trial.py" --hepta "$ROOT" --author "$AUTHOR" --g3 "$G3"
"$PYTHON" -IB "$D/server.py" --hepta "$ROOT" --author "$AUTHOR" --g3 "$G3"
```

The launcher verifies the host checkout and the four author files before
using them. The author tool builds only its two pinned HIA images with
G3, checks their exact bytes, then uses them for spelling comparisons,
range readback and splices. Direct dependencies are checked again for each
request. This assumes a trusted interpreter, SDK and checkout. The MCP
arguments cannot select paths, programs, devices, assembler settings or
workers.

## First edit

1. Call `hia_opcode_help` with `{}`. The response's `result.examples`
   contains three complete argument objects. Send the first unchanged to
   the same tool. For your own program, provide a `source` string. You
   may also supply its lowercase UTF-8 `source_sha256` to check freshness.
2. Inspect `result.diagnostic`, `location`, `context`, `choices` and
   `blocked` where present. With `int.add(x,one)` the integer mode is
   missing. If the function lacks the trap effect, `int.add.checked`
   fails whole-program verification. Wrapping may still be wrong for
   your intended behavior. The second example declares the effect so
   both choices can be reviewed.
3. To request a preview, copy one choice's `confirmation` fields
   (`source_sha256`, `choice_sha256`, `replacement`) into a new object
   alongside the exact original `source`. Send that object to
   `hia_opcode_repair`. An empty replacement explicitly deletes a token.
   The third example removes a leading plus from a decimal literal.
4. Compare `result.old`, `result.new`, the revised source and its Core
   digest. Resubmit the returned source to `hia_opcode_help` for a new
   diagnosis. Acceptance concerns syntax and Core admission only. A
   changed instruction can have different behavior.

An invalid HIA program can be successfully diagnosed. Check
`result.accepted` within a diagnosis. Tool misuse or stale evidence yields
`isError=true` and a bounded rejection. The source and preview limit is
65,536 UTF-8 bytes. The structured response is limited to 512 KiB and also
returned as JSON text. Each confirmation binds the exact source, the
admitted candidate and tool identities. It is reproducible across matching
fresh sessions and conveys no authority to write, execute, publish or adopt.
The service keeps no source store.

## Test boundary

`trial.py` starts two separate server processes through the official MCP
client, verifies both discovered schemas, and reuses the first session's
confirmations in the second. The client reconstructs every preview as an
exact byte splice, checks the result with the hosted verifier and asks the
server to diagnose it again. It also tests a changed pinned file before
startup, stale and changed selections, rejected fields, invalid source sizes,
and two absent execution or adoption tools. The SDK can log warnings for
those two deliberately unknown tool names. The report contains digests and
counts without local paths or program text. Neither client nor server runs
the submitted programs.

The [observed replay](result.json) used SDK 1.29.0 and protocol 2025-11-25.
Two fresh sessions returned identical transcripts across 68 total calls.
Each completed six previews, including independently checked byte edits.
A changed input pin prevented startup. These measurements cover the local
stdio experiment only.
