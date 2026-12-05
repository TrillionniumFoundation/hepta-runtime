# Fixed-reference metadata identity and public evidence projection

This edition replaces two operational provenance strings in the required
environment packet with logical artifact names. All other packet values and
all 13,117 consumed F64 words are unchanged. The exact packet, compiled source
and journal identities change, so this edition received its own complete CLI
build and two actual native full64 transactions.

The code remains based on the native08 prerequisite branch, not directly on
main. The declared owner source identity is
`88db4f01a3ce854a7bad7d77fbe546c5566000fd1617f49405528f4ece7dab37`.
The new packet SHA256 is
`afccf5a275016f6c49c3caff2cc9098a6addc97dd089bbf3035c353a88a8149b`.
The old packet is rejected. No journal is reinterpreted across source identities.

## Actual isolated qualification

| Gate | Observed result |
| --- | --- |
| Cold full build | Seven commands passed in 598.361 seconds |
| Focused tests without default features | 113 passed |
| All-feature reference and ridge tests | 32 passed: 9 reference and 23 ridge |
| Both Clippy configurations and full CLI | Passed |
| External MCP regressions | 2 passed |
| Frozen negative full64 transaction and replay | Native rejection, complete inverse, 147 checks in 8 RPCs |
| Frozen positive full64 transaction | Native acceptance, complete inverse, 254 checks in 3 RPCs |
| Metadata equivalence | Exactly 129 identity leaves projected reversibly; all other quality values identical |

Both transactions used the same new binary and the existing retained owner and
durable journal. Restoration came from the native transaction; neither harness
sent a separate patch or restore RPC. The original source and active pointer
were unchanged. The positive root mean interval at extra cost zero remained
`[0.0039018128941836964, 0.0039018128946724973]`; the negative cohort retained
229 negative knots. There was no new candidate selection or scientific refit.

The local build used Rust 1.95.0, nextest 0.9.137, a cold target, exact locked
dependencies, optimization level zero, no LTO and one build worker. Its 113 and
32 counts include actual execution of the new consumed-word identity test in
both feature configurations. Normal release and full repository CI remain
separate gates for the new commit; the earlier PR401 CI is historical evidence.
Original preparation failures and an unresolved postcontrol launch remain in
the private audit chain. Later success does not relabel these earlier outcomes.

## Public files and reproducibility boundary

The 284 task-original qualification files are narrowed to 21 exact historical
mathematical/reader sources and the migrated required asset. The 262 raw
projection files have separate private preservation, including their hashes
and complete original bytes. Public summaries contain no model, world graph,
operator account, machine address, raw owner journal or private storage link.
Historical Git objects and distributed copies remain accessible.

The 21 retained sources keep their original bytes. Some embed historical packet
or source pins; they are replay sources for their exact private archive, not
newly qualified readers for the migrated public packet. The prior QR numerical
summary also remains an explicitly historical qualification. Its generic
examples use no checkpoint.

The captured 761-file build manifest included two historical inventory records
that are removed from the current projection. Static source/include and CI
packaging audits found no compile dependency on either record; neither belongs
to the 30-source owner identity. The captured build manifest is not advertised
as a manifest of the narrowed current Git tree.

From the repository root, run:

```sh
python3 -B qualification/fixed-reference-metadata-20261205/verify_public.py
python3 -B qualification/qr-all-cost-integration-20261205/verify_public.py
python3 -B -m unittest discover -s qualification/fit53-reference-all-cost-20261205 -p test_all_cost_algebra.py -v
```

The first command verifies current public bytes, reconstructs the exact
30-source identity and checks the packet's complete consumed-word stream. The
second checks historical anonymous QR arithmetic. The five synthetic all-cost
tests use no model or private world. These commands do not run Rust or replay
the private full-cohort owner transactions.

The native guard validates a proposed edit under a fixed finite-graph law with
unit discount, nonnegative Q32 costs and a cost coordinate that does not change
features or probabilities. Candidate construction remains external. This
edition does not certify unseen-world returns, an autonomous optimal planner,
general production NDU, incumbent adoption or the separate Reset experiment.
