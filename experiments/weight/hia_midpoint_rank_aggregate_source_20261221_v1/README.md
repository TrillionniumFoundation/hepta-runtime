# HIA midpoint N and ordered rank aggregation — SOURCE_ONLY

This directory contains two new integer/buffer entry generators, their exact ABI, independent references, and a draft 40-case qualification matrix. Nothing in this directory has been generated into HIA text, compiled, referenced, or run as a native target.

- `wsp_midpoint_cut26` constructs a complete N/D cut and the exact 480-byte H26 wire, or an explicit zero-H constant result.
- `wsp_rank_aggregate` applies the original allowed-action rule and intersects every ordered local interval for one independent coordinate, retaining local empty states and strict-update witnesses.

The four helper sources are byte-identical to the retained inverse-add source lineage. This does not qualify their new composition.

The existing real319 V3 actual result remains at commit `e96704e0de51df0eaaba0cda6de7935071136dc8`; it is not rerun here. No new candidate, model, Actor, DP, NDU, live-MCP or production claim is made. A future real-data bridge must additionally verify every saved threshold word against this new entry's declared range; inverse-input bounds alone do not prove inverse-output bounds.

Read `ABI_FOR_REVIEW_ZH.md`, `METHOD_FOR_REVIEW_ZH.md`, `SOURCE_READY.json` and `FUNCTIONAL_GATE_PLAN.json`. The complete source ZIP is retained under the Library identity in `SOURCE_LIBRARY_RETENTION.json`. There is no execution request.
