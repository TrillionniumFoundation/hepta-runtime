# Actual published current input schema and request syntax fixtures

A strictly pure source-only check against the **actual returned** #662 legacy tools/list wire SHA256 `2639ef7bbd57d6466224c7a111b3409cf393ab0ee853373f354a9a7e5d32cdb1`. Its first 12 HIA input-schema definitions exactly equal the current immutable Core/Runtime full catalog. Exact Runtime `4544be62643af7116c2a59a588f685dd0dfafa7e`, Core `9a82b6d732ea3458b25f44ca1c5e7a611d092e07`. Exact original SDK request, raw input diagnostic and canonical input schema source models are reauthored and checked. No P_ADMISSION context/ordinal gate, service/session/dispatch, bridge, owner, artifact path, installed tool, actual employment of any business command or native target is invoked or changed. These examples are synthetic syntax/schema data only and must not be submitted as real requests or evidence of authority.

`PER_TOOL_INPUT_SCHEMA_DELTA.json` compares the exact historical eleven-tool **inputs** to the actual twelve published current inputs, with original/currents SHA256, required/property names, complete changed paths, and SDK/catalog ordinals. The current input changes are narrower than the broader six-tool contract delta from #645:

| Tool | Exact current input delta |
| --- | --- |
| hia_describe | Added optional `observation_key` |
| hia_candidate | `change` accepted import format choices now include `core-workspace-json.v1` and `module-workspace-json.v1` |
| hia_emit | Added complete `explicit_scalar_leaf` and `explicit_x64_scalar_leaf_module_plan` codegen branches; output kind adds `executable` |
| hia_slot_status | Newly declared complete input (`catalog_sha256`, `request_key`, `target_slot`); SDK ordinal15, catalog schema ordinal12 |
| hia_artifact, hia_read, hia_context, hia_inspect, hia_verify, hia_evaluate, hia_adopt, hia_rollback | Input schema exactly unchanged; a changed tool description or output schema must not be mistaken for changed input |

`PORTABLE_REQUEST_FIXTURES.json` contains 12 complete portable synthetic `tools/call` input fixtures, one per published tool, and 7 actual new-profile input variants (describe observation, two candidate import forms, three emit variants, slot status). They use the exact current catalog pin when required, synthetic named data and no real artifact/slot. No inferred system-specific paths or actual tool operation are necessary to generate them. Conditional shapes are generated from the full published schema, then validated against the exact original hosted checker and actual source models. They are not an API client or executable request runner.

Actual 197 original Core source VM calls, all under the original public 10M source-observation budget: 69 actual SDK request syntax calls, 67 actual original raw diagnostic calls, 61 actual complete canonical input schema calls. 61 complete actual request and value cases (23 admitted, 38 refused), with SDK raw argument spans exactly matching the supplied synthetic bytes and zero raw/canonical-source ↔ original full hosted-schema admission mismatches. Six actual duplicate-Value tests verify last-key-wins in the raw input profile (including escaped decoded property names) and strict raw duplicate refusal when the canonical input selector is used; SDK preserves each exact raw argument span. Eight malformed/unknown/notification syntax controls select no HIA input schema. Actual diagnostic error data is preserved; no claim of identical host and native error strings is made. This is finite source execution, not full native or installed-owner admission and not permission to run an operation. Original public/native limits remain unchanged.

Reproduce on exact clean source refs with immutable #662/#645 objects available; the source statements never call an actual tool:

```sh
python3 -I -B qualify_published_request_schemas.py --runtime /path/to/runtime --hepta /path/to/core --output /tmp/published-schema-controls.json
```

The complete actual report is deterministically compressed and pinned by `PUBLIC_SUMMARY.json`. Physical current schema compilation/admission and installed ordinary native MCP business authority remain separate gates. Source-only fixtures do not grant authority, alter any owner or imply real application actions.
