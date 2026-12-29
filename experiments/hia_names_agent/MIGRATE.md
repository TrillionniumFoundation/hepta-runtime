# Preview and recover a v2 spelling through one local tool

Use [ONBOARD.md](ONBOARD.md) for a fresh directory `D` with the original
14 HIA tools. Use [LEARN.md](LEARN.md) for the request protocol.
Set `AUTHOR` to the matching Hepta author directory including
`compact_v2.py`, `compact_v2.sh` and `compact_v2.hia.inc`. Keep the
same ordinary FRAMES compiler `F`. Add one new native operator.

```bash
set -euo pipefail
bash "$AUTHOR/compact_v2.sh" "$F" "$D/compact"
python3 -IB migrate.py config --tools "$D"
printf '%s\n' '{}' '{"lesson":"migration"}' |
    python3 -IB migrate.py json --tools "$D"
```

Use the client entry printed by `config` to launch `migrate.py mcp`.
This optional endpoint uses a single `hia` MCP tool for the existing
18 checked operations and two new spelling operations. It leaves the
other launchers intact.

1. Send `{}`, then `{"lesson":"migration"}`. Send the first item in
   `result.calls` for a complete v1 example.
2. For another source use `hia_bindings` to obtain its exact
   `source_sha256`. Send `hia_compact_v2` with `source`,
   `source_sha256` and `check`.
3. Choose `core` for an independently reassembled source preview.
   Choose `direct` for an additional byte-for-byte comparison of the
   complete unprefixed FRAMES products. Both inputs must be accepted.
   A rejection yields `direct_unavailable` and no candidate. The
   endpoint never supplies a command prefix or adapter. If the text
   stays identical, direct mode calls the compiler just once.
4. Inspect the returned source, inverse records, source sizes, Core
   evidence and any explicit product check. Preserve all inverse records
   in order. Select `lesson.restore` and copy the fields named in
   `lesson.restore_fields` from the preview to its `arguments`. Send
   that call. `hia_restore_spelling` verifies the original digest and
   repeats the forward projection to check the inverse itself.
5. Review both texts before deciding how to use them. No request writes
   a submitted source, installs an edit or executes a product.

The two migration operations always include their full result.
Use `{"schema":"hia_compact_v2"}` and `{"schema":"hia_restore_spelling"}`
for their input constraints. The optional `expand` flag applies only to
the 18 inherited operations.

```bash
python3 -IB migrate_client.py --tools "$D" | cmp - migrate-example.json
python3 -IB migrate_client.py --tools "$D" --transport mcp | cmp - migrate-example.json
python3 -IB migrate_client.py --tools "$D" --trial | cmp - migrate-checks.json
```

The [example](migrate-example.json) preserves an 832-byte scalar object.
The [replay](migrate-checks.json) makes 92 requests in two cold JSON
Lines and two cold MCP sessions. It reuses the first session's inverse
in later sessions, covers CRLF and UTF-8 comments, and exercises nine
refusals per session. An unexported function passes Core and fails
direct mode. The source projection is deliberately conservative. It
does not certify the compiler or authorize deployment.
