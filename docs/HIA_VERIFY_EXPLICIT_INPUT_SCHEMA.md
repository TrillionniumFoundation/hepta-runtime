# Explicit verification input in the default Runtime catalog

The default build embeds the complete 474,385-byte Hepta catalog with SHA256
`b62a112d2a6fb258b6b7ae46a1364ca67a037e9bdaf4718eebdee5a338db12cf`.
Its selected Hepta commit is recorded in the active
[source pair](HIA_SOURCE_PAIR_INTEGRATION.md). Updating source does not update an
installed Worker, its administrator configuration or a client's tool schema.

## Scope of the schema change

Only `hia_verify.inputSchema` changes. Three conditional `allOf` members become
six complete, closed object alternatives, partitioned by the subject group and
whether `base_program` is null or a complete Artifact. All eight required fields,
nested schemas, claim-array bounds and uniqueness checks remain. The accepted
JSON request set is unchanged:

| Subject group | Null base: permitted claim items | Artifact base: permitted claim items |
| --- | --- | --- |
| core | core_admission | core_admission, behavior_equivalence |
| canonical_lowering or agent_machine_plan | core_admission, lowering_refinement | core_admission, behavior_equivalence, lowering_refinement |
| native_artifact | core_admission, lowering_refinement, encoding_check | all four original claim items |

An array must be nonempty and unique. This table does not require
`core_admission` to appear. No new proof, execution, adoption or owner authority
is conferred. All output schemas, annotations, descriptions and other tool inputs
remain exact. Error strings and catalog identities need not remain identical.

The Runtime validator already supports the required object and `oneOf`
vocabulary. Its request checks, provider dispatch, limits and handlers are
unchanged. Complete alternatives improve source-level schema presentation; this
does not establish how any particular external client converts the schema.

## Independent build and retained identities

| Contract | Identity and scope after this source change |
| --- | --- |
| default | New 12-tool catalog above |
| weight-owned-v1 | Original 15-tool catalog, SHA256 `fdf3aa4918d41e909fa48665d51a87584ac8ac546cc42b3ef1fd5877686fea67` |
| c703-native-v1 | Original 11-tool catalog, SHA256 `5fa3f5dd168df0eb4c3017df5326d916da0983ccc70c9ad2f4d862bb9913ca68` |
| retained preceding default | Exact 451,039 bytes in `hia_tool_catalog_retained_6b6800_v1.json`, SHA256 `6b6800f9033d8f1e54438b241be86f747f9cb2597258a14fbc478f0eec5b5e18` |

The retained default is reachable only through the existing complete original
owner path in non-C703 builds. It keeps its twelve-tool capability set and
cannot acquire the three owned-slot routes. Its digest is never replaced with
the new default's digest. The frozen weight-owned prefix is compared with these
exact preceding-default bytes, not with the later equivalent input syntax.

## Checks and generation

The default Rust controls compare all 128 subject/base/claim-membership cases
and 32 malformed cases with the original validator under both schemas. Python
catalog controls pin the entire new input before projecting it back to the
original input for historical whole-catalog comparisons. A modified new
constraint cannot pass that projection. Existing annotation, full-registration,
profile-selection and output-schema checks remain.

`deploy/hia_mcp_catalog.py` remains the generator of
`deploy/contracts/hepta-hia-agent-native-v1.json`. That file has its own
sorted, titled tool-list digest; it is not the complete source-file digest.
The nine administrator examples select the new default catalog identity while
retaining placeholder installation pins and every original resource limit.

These source changes need their own normal generator, Rust, protocol and paired
integration results. Earlier schema tests or native receipts do not qualify the
new Runtime/Hepta pair or an installed service. Existing historical `hia/`
source-closure records and the 229-row REA compatibility ledger are unchanged.
