# NativeJobs configuration profile

This profile implements the complete `NativeJobEntries` configuration added in Runtime commit `f3986ecaa99efcd38c99728113cc3406167ffbb3`. It is a successor to the existing configuration images. The original sources and their qualification domains remain byte for byte reconstructible.

## Runtime images and consumers

| New source | Replaces in the current configuration profile | Consumer |
| --- | --- | --- |
| `native/process_config_json.hepta` | `native/config_json_span_rea.hepta` | Installed configuration JSON decoding, typed arena creation, complete typed serialization |
| `native/process_config_validation.hepta` | `native/config_validation_span_hia_catalog_v1.hepta` | Full RuntimeConfig validation and the original host_list/effective_config projections |
| `native/process_config_identity.hepta` | `native/config_identity_rea.hepta` | Complete canonical typed serialization and policy SHA-256 |
| `native/process_config_rea_profiles_value.hepta` | `native/rea_profiles_value.hepta` | Public REA profiles value owner, which independently admits the complete installed configuration arena |

The REA value image must move with the other three images. Its original embedded Host schema rejects the new arena even when native_jobs is absent or null. Its original profile renderer and SHA-256 implementation remain intact.

The configuration MCP frontend forwards queries; it contains no Host schema or RuntimeConfig serializer. Its query path reaches the shared installed owner and validation operations 2 and 3. effective_config uses the original allowlist of capabilities and counts. It does not expose native job executable paths or hashes. The complete configuration serialization belongs to the JSON and identity images.

The installed owner binary_named_host helper returns the first Host field's arena-relative offset, not the Host node offset. Given `table = binary_named_host(...)` and `base = region(workspace, 2) + 24`, field i is `base + table + 64*(i-1)`. String data is `base + get(node+32)` with length `get(node+40)`; bool, enum and integer values are at node+24. The Host projection successor is integrated separately by its owner.

## Preserved wire and memory contracts

JSON uses the original 40-byte HRCFGJ01 request: mode at +8, schema type at +16, default-path length at +24, JSON length at +32, then the two byte strings. Mode 1 returns complete typed serialization and mode 2 returns HRCFGA01.

Validation uses the original 24-byte HRCFGV01 request: operation at +8, arena length at +16, then the complete arena. Operations 1/2/3 remain validate/host_list/effective_config. The response remains HRCFGR01 with status at +8, diagnostic at +16, payload length at +24 and payload at +32.

Identity uses HRCFGI01 with the same 24-byte header. Operation 1 returns the 32-byte digest and operation 2 returns the complete typed serialization. The REA value owner uses operation 3 and returns the original HRCFGM01 frame.

All existing raw return codes, HGRWS002 growth frames, continuation receipts and regex child graph remain unchanged. The native compiler remains d3e2c90173cf733e42b299d0c4274df4b593a12f, with the original history.v1 buffer profile and original program budgets.

Every arena node remains 64 bytes: type +0, next +8, first child +16, count or scalar +24, data offset +32, data length +40, map key offset +48, map key length +56. Offsets are relative to the start of HRCFGA01. A validation/identity request adds its 24-byte outer header to an arena pointer.

## New schema

Host type 101 keeps all nineteen original physical field positions and appends native_jobs at physical field 20. The Host node count is 20. The new declaration, struct-sequence and serialization order is native_jobs followed by the nineteen original fields. Absent and null native_jobs serialize as the complete original bytes with no new key; their original policy identity remains unchanged.

NativeJobEntries is type 109 with five required fields, in order: entry, submit, observation, cancel, launcher. Each field has type 110 NativeJobPin, containing executable and sha256 in that order. Unknown fields remain rejected. The original Rust role names, path predicates, byte limits, lowercase SHA-256 checks and Linux-only rule are preserved.

NativeJobs validation runs at the exact original point before the old Host checkpoint and permission checks. The ordinary error string preserves the original anyhow context boundary. Operator allowed_cwd_prefixes retains the current f398 predicate, which differs from the historical configuration profile.

A complete typed fixture is produced by `tests/hia_native/process_config_cases.py`: `value = config(); value["hosts"]["one"]["native_jobs"] = jobs()`. The fixture role paths and hashes exercise configuration admission; they do not assert that target executables are installed.

## Reproduction

`authoring/process_owner/config_author.py` derives all four sources from complete original programs and proves the exact predecessor inverse. `config_sources.json` binds the source closure. `config_build_native.py --runtime ROOT --hepta HEPTA --output NEW_DIRECTORY` repeats the normal derivation and compiles all four with the original compiler. An explicit `--native-build CACHE` can reuse its independently checked bootstrap cache; component module names include the fresh output-directory label.

`config_build_original.py` builds an observer from complete unchanged current Rust declarations, the complete RuntimeConfig validation method, original policy_digest body and complete current projection functions/DTOs. Cargo versions and checksums are compared to the exact original Cargo.lock. Historical provider templates remain independently identified; NativeJobs validation cases use empty provider profiles.

`tests/hia_native/process_config_native.py` compares current typed acceptance, complete serialization, current validation, policy identity and both public projections using the original regex graph. It separately checks the full retained Host object corpus and exact None outputs. `process_config_readers_native.py` retains all forty complete original REA profiles captures and exercises absent, null and Some NativeJobs contexts.

These source and component gates do not claim that the default public runtime has been switched, that target role bundles are installed, or that generic process handlers are complete. Those remain production integration work.
