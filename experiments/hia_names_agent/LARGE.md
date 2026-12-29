# Large HIA previews over both local transports

Use the [same launch settings](README.md) and the full
[fixed Hepta source tree](https://github.com/TrillionniumFoundation/Hepta/tree/586d7e1678220e7e73c0de4fb0be21a01cb29757).
Start from this directory with the documented Bash array `args`.

```bash
python3 -IB large.py "${args[@]}" --inputs "$ROOT" | cmp - large.json
```

When the pinned source texts are staged separately, point `--inputs`
to the directory containing their original relative paths. `--hepta`
still selects the Python package. The harness checks each source digest
before sending the text to the server.

[large.py](large.py) opens a fresh JSON Lines process and then a fresh
MCP stdio process. Both read the same two modules. For each module the
client requests the first 64 logical bindings, the final two entries,
a rename of the first argument of `f0` from `v0` to `inputBytes`, then
the inverse preview. It checks every changed token against the original
source, applies those byte edits independently and compares the revised
source and its digest. The inverse must recover the original bytes and
Core digest. The two transports must return identical payloads for every
request. No submitted module is compiled or executed.

Each page resubmits the full source and repeats admission. Pagination
bounds the response inventory. It does not reduce the source transmission
or check the latency of a long interactive session. The serialized
payload sizes below exclude protocol wrapping and MCP's matching text copy.

The [observed replay](large.json) completed all 16 requests. The largest
tool payload was 600,923 bytes. Both modules returned the same source
and Core after the inverse operation in both sessions.

| Source | Original bytes | Visible declarations | Logical bindings | Changed ranges | Preview bytes |
| --- | ---: | ---: | ---: | ---: | ---: |
| `agent_response_schema.hepta` (v1) | 569,966 | 19,088 | 18,532 | 5 | 570,006 |
| `status.hepta` (v2) | 437,979 | 16,105 | 16,105 | 3 | 438,003 |
