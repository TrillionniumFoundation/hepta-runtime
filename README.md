# R791 complete-pipeline original evidence

This is an evidence-only branch. It has no executable GitHub Actions workflow and changes no product source branch.

The original source pair is Core `67bd311e8a30f0a5979d03a438b740931a8f4c10` / Runtime `79153092928a94ba2c57e35cb6dd0148644e6ded`. The immutable source artifact is 18309662634, 107259541 bytes, SHA256 `b67cbf729aceaa68ce05cec47fc3e8ae658f7d1d7c1b9c3bd815d1422cad3b05`.

## Contents

- `REVIEW.json` describes the exact observed scope and all original pins.
- `CUSTODY.json` includes seven small raw originals, four complete reader REPORT bodies and terminals, all full job-log pins, ordered part references and the bounded UTF-8/base64/SHA256/fixed-zlib helpers.
- `parts/` retains complete compressed bytes for the two large reports and four member inventories. Concatenate parts by original path and part index, verify each compressed pin and the whole compressed pin, decompress, then verify the exact original bytes and SHA256. Do not reserialize the raw JSON: its native9 integer text is authoritative.
- `reader/` preserves the actual reader, frozen plan and workflow as documentation. The workflow is deliberately outside `.github/workflows/` and cannot dispatch from this branch.
- `READER_GITHUB_JOBS.json` is the complete original REST response for all four successful readback jobs.

The four readbacks ran in run 52931896514, with the unchanged 240-second read-only budget and 120-second download limit. All 7434 outer ZIP members were streamed through CRC/SHA checks, and the four complete member inventories agree. The nine recovered originals total 38382987 bytes and were independently checked against the exact original CRC and SHA.

The MCP report records 119 calls, including four intended scope refusals, across two sessions. The separate object consumer records 55 calls and three explicit reviewed fixture executions with matching exits 37, 47 and 65. Both reports retain `whole_worker_native=false` and hosted Python Worker JSON/journal. These observations do not establish the native 201/17 installation chain, Mac Rust, a newer source pair, or a final release tuple.
