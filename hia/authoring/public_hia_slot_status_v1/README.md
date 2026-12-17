# HIA slot-status native transport

This additive source author derives `hia_slot_status` as public selector 46, private request magic `HHIQ0012`, and gateway owner slot 98. It preserves every existing declaration and registered selector. Arguments, request keys and metadata remain original wire bytes.

The author admits complete pinned predecessor sources, reproduces the whole predecessor policy, then proves the inverse of each additive source change. It also requires the generated frontend and gateway to match the SHA-256 identities observed before an execution environment failure. The source author itself has been reconstructed and has a new identity.

`OBSERVED_BEFORE_ENVIRONMENT_LOSS.json` records prior completed tool observations. The raw report and native archive from that environment are unavailable; the record is not a replacement for a new retained native test run.

The default route and embedded native service owner are not enabled or qualified by this transport increment. The remaining owner gate must preserve service ordinals 1–15, map a new internal ordinal 16 to public input/output schema 12, and exercise actual keyed slot-ledger/journal state through a fresh native service.

## Reproduce source

Run from the repository root with a Hepta source checkout:

```sh
python3 hia/authoring/public_hia_slot_status_v1/author.py --runtime hia --hepta /path/to/Hepta --write
```

Omit `--write` to verify tracked generated sources. This Python author runs only at development/build time; the emitted HIA owns the transport policy.

## Service routing successor

The additive service source now preserves service ordinals 1–15 and assigns
slot status ordinal 16, mapping it to public schema ordinal 12. The catalog
contains the complete twelve public tool schemas. SDK ordinal 15, bridge ordinal
13 and the additional provider string identity remain separate namespaces.

The native routing gate runs the complete `dispatch`, `response`, `admission`
and `catalog` entries. The retained report records 19 actual native calls and
four newly compiled images under the explicit development compiler. It verifies
the whole catalog projection, altered identity/order refusals, catalog-bound
admission, the required audit transition, input schema ordinal mapping and
response schema mappings. Session descriptors, audit acknowledgements and digest
inputs are explicitly controlled fixtures. This does not establish SDK/schema,
journal/ledger or durable service execution.

Reproduce and run that exact component scope:

```sh
python3 -B hia/authoring/public_hia_slot_status_v1/author_service.py \
  --runtime hia --catalog /path/to/Hepta/docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json \
  --output /tmp/hia-slot-service-sources --roles dispatch response admission catalog
python3 -B hia/authoring/public_hia_slot_status_v1/qualify_service_routing.py \
  --runtime hia --hepta /path/to/Hepta --bootstrap /path/to/development-bootstrap \
  --sources /tmp/hia-slot-service-sources --output /tmp/hia-slot-service-routing
```

The author always reproduces all 64 retained source owners and checks the complete
catalog before deriving the explicit subset. Omitting `--roles` still requires
every successor to satisfy the unchanged module budget. No partial-source result
qualifies omitted roles.

Complete SDK and input-schema sources are retained even though the current
classic compiler rejects their recursive calls; both old and new SDK refusal
receipts are included. The complete output schema has 176 functions and 8,859
operations, so it requires the separate general workspace/module compilation
gate. Core v9 input-schema word64 operations also require explicit compatibility
in that path. No functions, recursion or schema predicates are removed to obtain
these component results. Cold qualification, installed business, the public
default route and old-stack removal remain false.
