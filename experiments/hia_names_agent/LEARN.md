# Learn HIA one call at a time

[learn.py](learn.py) exposes one local MCP tool, `hia`, or the same
requests as JSON Lines. It calls the checked 18-tool engine from
[ONBOARD.md](ONBOARD.md). Use that document's one-time build to set up
`D` on trusted Linux x86-64. No additional HIA compilation is needed
to start the server.

```bash
python3 -IB learn.py config --tools "$D"
printf '%s\n' '{}' '{"lesson":"syntax"}' |
    python3 -IB learn.py json --tools "$D"
```

For a client supporting stdio MCP, use the entry printed by `config`.
It runs `python3 -IB learn.py mcp --tools "$D"` with absolute paths.
Pick either this entry or the full catalog in ONBOARD. Both examples use
the same client key. No command writes a client configuration file.

## First session

1. Send `{}` to `hia`. Forward `result.first` unchanged to `hia`.
   Inspect typed parameters, results, declaration ranges and use counts.
2. Send `{"lesson":"syntax"}`. The list `result.calls` contains two
   complete requests. Submit each to `hia`. The v2 example uses an
   inherited entry list and a comment. The v1 example spells out its
   entry parameters. Both produce the same typed Core digest.
3. Ask for one lesson from the initial `result.lessons`. Use each
   returned call as an example. To edit your own module, provide its
   original UTF-8 including comments and exact line endings. Get new
   selections from `hia_bindings` on this source.
4. For exact input constraints send `{"schema":"hia_rename"}` or the
   name of another operation. Each invocation validates the original
   operation's arguments. A caller never supplies a path.
5. After an edit read back the new text and obtain fresh digests before
   the next proposal. All changes require review.

| Lesson | What to inspect |
| --- | --- |
| `syntax`, `rename` | Two spellings, typed names, uses and a checked inverse |
| `workspace`, `slice`, `loop` | Scoped documents, return positions, control and back edges |
| `move`, `object`, `payload` | Legal moves and measured whole product changes |
| `diagnose`, `edit`, `swaps` | A mismatched header, selected fields and supported commutative laws |
| `size`, `batch`, `recent`, `native` | Explicit byte goals, suggested exchanges and final selection |

For `native`, send the supplied discovery call. Copy its exact original
source into `result.native_size.arguments.source`, then send
`result.native_size`. Add the lesson's `indexes` for a subset.
Compare `decision`, `cost` and `proof`. A smaller payload cannot establish
a runtime speedup.

## Worked source edit

[learn_example.py](learn_example.py) starts with no source, requests the
syntax lesson and inspects the result binding in each example. The client
asks for its operator context. It changes wrapping subtraction to wrapping
addition and renames the result to `sum`. The first change intentionally
changes behavior. Only the rename is checked for alpha equivalence. The
two final sources give the same Core digest and the same 832-byte complete
direct product digest. [The receipt](learn-example.json) contains the
actual v1 and v2 source previews.

```bash
set -euo pipefail
python3 -IB learn_example.py --tools "$D" | cmp - learn-example.json
python3 -IB learn_example.py --tools "$D" --transport mcp | cmp - learn-example.json
python3 -IB learn_trial.py --tools "$D" | cmp - learn-checks.json
```

## Recover the full evidence

A compact operation reply preserves the result, authority, status and
success flag. Ask for `{"identity":true}` to obtain the full engine
identity and operation list. Verify `identity_sha256`, then reconstruct
the original reply using `schema=record_schema`, the full `identity`,
`result`, `authority`, `status` and `ok`. Check its `reply_sha256`.
Both digests use sorted ASCII JSON with compact separators and no
trailing newline. Alternatively add `"expand":true` to a tool request
to obtain the original full response directly.

[The trial](learn_trial.py) checks 276 requests in four fresh sessions
against a separate standard JSON server. It exercises all 15 lessons,
all 18 tools with nonempty arguments, all 18 input schemas and six
refusals per session. It reconstitutes and compares every forwarded
compact operation reply, including a stale source refusal. Replays
compare byte-identical evidence across both transports.

| Per session, canonical response JSON bytes | Standard | Compact |
| --- | ---: | ---: |
| Initial guide or first example with lesson index | 32,650 | 979 |
| Same 26 forwarded operations, including one refusal | 262,165 | 86,405 |
| Optional separate identity lookup | included above | 7,648 |

The first compact reply defers the other examples. The table counts JSON
bodies without transport envelopes, request bytes, separately retrieved
lessons, schema queries or expansion checks. It does not estimate tokens,
latency or total session traffic. The server still generates the full
guide internally. The [replay receipt](learn-checks.json) records the
counts and hashes. No preview executes or loads a submitted product.
