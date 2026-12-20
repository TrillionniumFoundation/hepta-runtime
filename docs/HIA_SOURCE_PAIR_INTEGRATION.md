# Explicit Hepta / Runtime source-pair qualification

<!-- BEGIN GENERATED HIA SOURCE PAIR -->
The active default selects Hepta
[`282ba8aa1dd3d7d6f72e282695ea3712cb5ea0c0`](https://github.com/TrillionniumFoundation/Hepta/commit/282ba8aa1dd3d7d6f72e282695ea3712cb5ea0c0).
Runtime is the exact event head selected by the workflow. A reusable audited
workflow caller may explicitly select another exact Hepta commit; the run's
recorded source pair then identifies that selection.

The embedded `src/mcp/hia_tool_catalog.json` contains 12 tools and
451,622 bytes, with SHA-256
`0a5897f6b31fed8cb45fba045573061c74b1da3bc63ec40ac9eb0c60f0bfdb56`. This is the Runtime catalog byte identity;
the existing qualification gates must compare it with the selected Hepta
checkout and record their own outcomes. No historical pass or installed
Worker identity is inferred from this selection.

The common, audited, explicit product and native leaf-reuse workflows,
their source-pair wrapper and the scalar-call driver use this active
default. The original
Worker terminal and slot transport fixtures retain their own source pins
and do not qualify this pair.

This block, these workflow defaults and the scalar-call and native
leaf-reuse driver catalog identities
are generated from [`config/hia-source-pair.json`](../config/hia-source-pair.json) and the embedded catalog
by `python3 -I -B scripts/generate_hia_source_pair.py --write`. CI runs
`--check` to detect drift. This check establishes source consistency only.
<!-- END GENERATED HIA SOURCE PAIR -->

Earlier Runtime revisions selected Hepta
`21328c9acefd6edc105cf92106026b15758ca11c` by default. That source and its
historical runs retain their original identity and catalog. The active source
pin advances with the catalog transition; no old pass qualifies the new pair.
The preceding `ebe67b7b…d82d106` catalog stays available only for observation of
already retained original owners, including its original scalar-call execution
and complete-source profiles. Its proof schema does not acquire the new scalar
Core equivalence method. The earlier `4a5af01c…98abf` view retains complete-source
observation without scalar-call execution. Earlier retained catalogs keep their
original narrower permissions. No old owner acquires current admission.

`hia-source-pair-integration.yml` provides a manual replay of the same exact
pair using the same qualification body from the same Runtime commit. The
original audited workflow already runs automatically for relevant changes, so
the wrapper does not launch duplicate automatic native runs. A reusable caller
must supply an exact lowercase 40-character Hepta commit ID. Both checkout
identities are checked and preserved. No additional token or secret is passed,
and permissions remain read-only.

The original Runtime build, source-admission controls, 180-second cold replay
and 3-second cleanup, language qualification, Typed prerequisites, real MCP/SSH
integration, stage outcomes and raw evidence retention remain unchanged.
Selecting a new source grants no bypass of Runtime admission or source binding.

The current Hepta pin includes complete-source candidate selection, optional
complete discovery-resource reads, and the independently checked ARM stack-fault
normalization. Its catalog additionally describes the actual scalar-call Core
equivalence checker in all three verification result branches. Runtime retains
the exact earlier catalog bytes for old owners and binds new established results
to the selected scalar-call profile and pinned solver identity.

The earlier Runtime `e6156de9569790e706d1af7c3b2158210ebee78f` / Hepta
`0e494f6ef72109fd58cd4db07af5b072f92d1dfe` pair has a successful
[explicit product run](https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/50297884354).
Its original complete-pipeline and scalar-call artifacts remain evidence for
that exact pair; they do not qualify this changed catalog or source.

The additional [explicit product workflow](HIA_EXPLICIT_PRODUCT_INTEGRATION.md)
runs the complete-source object consumer and the explicit scalar-call MCP
chain as separate jobs, each with its own exact binary, fresh cold,
original owners and complete source checks. It preserves the required
audited common gate. See [scalar-call qualification](SCALAR_CALL_MCP_QUALIFICATION.md)
for its exact repeated-call and depth-four coverage and later lease owners.

The pair must obtain its own actual run results. A source contract or YAML
check validates configuration only. It does not establish that cold replay,
the candidate build or native integration succeeded. The complete-pipeline
source route additionally needs its actual ordinary MCP admission, source
construction, emission, restart, original-job replay and object-consumer gates.
The explicit scalar-call execution adapter also requires its own real MCP path;
its Hepta Worker qualification alone does not qualify that transport. Full
native business Worker closure, ARM target execution and production activation
remain separate requirements.

For a subsequent source update, change `hepta_source_sha` in
`config/hia-source-pair.json`, run the generator with `--write`, and review the
generated active and manual selectors, scalar driver and documentation together.
Retain the resulting Runtime/Hepta commit and tree IDs plus all original
outcomes. Compare the tested pair with the desired installed pair before any
deployment. Never infer an installation's source from a compatible result shape.
