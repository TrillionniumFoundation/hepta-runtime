# Native HIA finite-F32 box projection

The frozen `hia_f32_box_project_v1` integer kernel passed all 39 native calls
and an independent full-byte review, including exact search-step counts.
It plans the nearest representable point in a parent-centered box. It does not
select a model objective, certify a reference-centered ball, or grant quality
or production admission. The 49 existing parameter outputs reproduce a
previously rejected candidate; they are not a new checkpoint candidate.

Start with `HeptaRuntime_F32_Box_Native_Qualification_20261221_ZH.md` for results
and costs, and `MATH_AND_ABI_ZH.md` for the full numerical and buffer contract.
`source/` contains the generated HIA and its authoring sources; old helpers
remain byte-identical. `PROTOCOL_FROZEN.json`, `REQUEST_FROZEN.json`, and
`INDEPENDENT_REVIEW.json` identify the one executed request. The native
receipts and independent post-run result are in `qualified_native_v1/`.

The experiment was isolated from runtime production Rust changes and the
desktop gate. No existing patch ABI, owner source, checkpoint or old scientific
key was changed. This package does not add a production MCP planner consumer.

All private inputs, complete expected and native outputs, ELF, compiler closure,
and raw logs are retained in the private Library evidence archive. Public files
contain code, synthetic fixtures, commitments, scalar summaries and review.
`LIBRARY_RETENTION.json` is added after confirmed retention; it is external to
the immutable archive to avoid a self-referential file identity.

Reproduction must use a new isolated protocol and key. Frozen historical scripts
retain their original absolute paths and source hashes; do not rewrite them or
reuse the executed key. A portable reproduction should record an explicit path
amendment and retain its own source/toolchain pins. The independently reviewed
scalar oracle uses exponent and integer-division arithmetic, while the native
kernel searches the finite numeric rank space. Neither a host oracle result nor
the previous common-interval qualification alone is a new native pass.
